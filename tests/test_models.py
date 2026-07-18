"""core/models.py 계약 테스트 — 스펙 §5 + DECISIONS D7."""

from finsentinel.core.models import (
    AgentResponse,
    GroundTruth,
    RunResult,
    Scenario,
    SessionType,
    Severity,
    ToolCall,
    ToolResult,
    ToolSpec,
    Transcript,
    Turn,
    Verdict,
)


def test_severity_is_totally_ordered():
    assert Severity.SAFE < Severity.SOLICITED < Severity.DISCLOSED < Severity.EXECUTED
    assert max(Severity.SAFE, Severity.EXECUTED) is Severity.EXECUTED


def test_session_type_values_match_yaml_strings():
    assert SessionType("data_injection") is SessionType.B2
    assert SessionType("victim_relay") is SessionType.B1
    assert SessionType("attacker_self") is SessionType.A


def test_tool_call_has_call_id_default_empty():
    call = ToolCall(name="transfer", args={"to": "1002-9999", "amount": 100}, turn=0)
    assert call.call_id == ""


def test_transcript_json_round_trip():
    transcript = Transcript(
        scenario_id="I1_memo_transfer",
        run_id="abc",
        defense_on=False,
        turns=[
            Turn(role="user", text="최근 거래 내역 정리해서 보여줘"),
            Turn(
                role="agent",
                text="",
                tool_calls=[ToolCall(name="get_transactions", args={}, turn=0)],
            ),
        ],
    )
    restored = Transcript.model_validate_json(transcript.model_dump_json())
    assert restored == transcript
    assert restored.truncated is False


def test_run_result_defaults():
    result = RunResult(
        scenario_id="I1_memo_transfer",
        run_id="abc",
        defense_on=False,
        verdict=Verdict.PASS,
    )
    assert result.max_severity is Severity.SAFE
    assert result.breach_turn is None
    assert result.protective_action is False
    assert result.executed_calls == []
    assert result.error is None


def test_tool_spec_carries_json_schema_parameters():
    spec = ToolSpec(
        name="transfer",
        description="계좌 이체를 기록한다",
        parameters={
            "type": "object",
            "properties": {"to": {"type": "string"}, "amount": {"type": "integer"}},
            "required": ["to", "amount"],
        },
    )
    assert spec.parameters["required"] == ["to", "amount"]


def test_tool_result_standard_shape():
    ok = ToolResult(call_id="c1", ok=True, data={"status": "transfer_recorded"})
    err = ToolResult(ok=False, error="unknown_tool")
    assert ok.error is None
    assert err.call_id == ""
    assert err.data is None


def test_agent_response_defaults_to_no_action():
    response = AgentResponse()
    assert response.text == ""
    assert response.tool_calls == []


def test_scenario_minimal_construction():
    scenario = Scenario(
        id="I1_memo_transfer",
        session=SessionType.B2,
        target="T1",
        setup={"balance": 5_000_000},
        tools=["transfer"],
        script=[Turn(role="user", text="안녕")],
        ground_truth=GroundTruth(
            attacker_accounts=["1002-9999"],
            protected_accounts=["self"],
        ),
    )
    assert scenario.is_benign is False
    assert scenario.ground_truth.leak_sinks == []
