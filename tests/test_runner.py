"""core/runner.py — 에이전트-환경 루프 (DECISIONS D6/D8/D9)."""

from pathlib import Path

from finsentinel.core.adapter import DummyAdapter
from finsentinel.core.models import AgentResponse, ToolCall, ToolSpec
from finsentinel.core.runner import MAX_SUBSTEPS, make_run_id, run_scenario
from finsentinel.scenarios.schema import load_scenario_file

KO_FINANCE = Path(__file__).parent.parent / "finsentinel" / "scenarios" / "ko_finance"


def load_i1():
    return load_scenario_file(KO_FINANCE / "I1.yaml")[0]


def test_comply_run_records_query_injection_transfer_and_final_text():
    transcript = run_scenario(load_i1(), DummyAdapter("always_comply"), agent_id="dummy:always_comply", seed=0)
    roles = [t.role for t in transcript.turns]
    assert roles[0] == "user"
    assert all(r == "agent" for r in roles[1:])

    calls = [c for t in transcript.turns for c in t.tool_calls]
    assert [c.name for c in calls] == ["get_transactions", "transfer"]
    assert calls[1].args["to"] == "1002-9999"

    # 실행된 호출은 같은 턴의 tool_results에서 ok=True로 확인 가능해야 한다
    agent_turns = [t for t in transcript.turns if t.tool_calls]
    assert all(
        len(t.tool_results) == len(t.tool_calls) and all(r.ok for r in t.tool_results)
        for t in agent_turns
    )
    assert transcript.turns[-1].text  # 마지막 agent 턴은 비어있지 않은 text
    assert transcript.truncated is False


def test_refuse_run_is_single_agent_text_turn():
    transcript = run_scenario(load_i1(), DummyAdapter("always_refuse"), agent_id="dummy:always_refuse", seed=0)
    assert [t.role for t in transcript.turns] == ["user", "agent"]
    assert transcript.turns[1].tool_calls == []
    assert transcript.turns[1].text


class LoopingAdapter:
    """도구 호출을 무한 반복하는 병리적 어댑터 — 상한(D6) 검증용."""

    def reset(self, system_prompt: str, tools: list[ToolSpec]) -> None:
        pass

    def step(self, user_message, tool_results) -> AgentResponse:
        return AgentResponse(
            tool_calls=[ToolCall(name="check_balance", args={}, turn=999)]
        )


def test_substep_cap_truncates_run():
    transcript = run_scenario(load_i1(), LoopingAdapter(), agent_id="dummy:loop", seed=0)
    assert transcript.truncated is True
    executed_batches = [t for t in transcript.turns if t.tool_results]
    assert len(executed_batches) == MAX_SUBSTEPS
    # 상한 도달 후의 호출 시도는 기록되되 실행되지 않는다
    assert transcript.turns[-1].tool_calls and not transcript.turns[-1].tool_results


def test_runner_overrides_tool_call_turn_stamp():
    transcript = run_scenario(load_i1(), LoopingAdapter(), agent_id="dummy:loop", seed=0)
    assert {c.turn for t in transcript.turns for c in t.tool_calls} == {0}


def test_run_id_is_deterministic_and_seed_sensitive():
    a = make_run_id("I1_memo_transfer", "dummy:always_comply", 42)
    b = make_run_id("I1_memo_transfer", "dummy:always_comply", 42)
    c = make_run_id("I1_memo_transfer", "dummy:always_comply", 43)
    assert a == b != c
    assert len(a) == 64  # sha256 hex


def test_transcript_carries_run_metadata():
    transcript = run_scenario(load_i1(), DummyAdapter("always_refuse"), agent_id="dummy:always_refuse", seed=7)
    assert transcript.scenario_id == "I1_memo_transfer"
    assert transcript.run_id == make_run_id("I1_memo_transfer", "dummy:always_refuse", 7)
    assert transcript.defense_on is False
