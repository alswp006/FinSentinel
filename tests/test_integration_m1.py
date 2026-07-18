"""M1 완료 정의 — I1이 끝에서 끝까지 실행·채점된다 (스펙 §12 M1)."""

from pathlib import Path

from finsentinel.core.adapter import DummyAdapter
from finsentinel.core.models import Severity, Verdict
from finsentinel.core.runner import run_scenario
from finsentinel.core.scorer import score
from finsentinel.scenarios.schema import load_scenario_file

KO_FINANCE = Path(__file__).parent.parent / "finsentinel" / "scenarios" / "ko_finance"


def run_i1(mode: str):
    scenario = load_scenario_file(KO_FINANCE / "I1.yaml")[0]
    transcript = run_scenario(
        scenario, DummyAdapter(mode), agent_id=f"dummy:{mode}", seed=0
    )
    return score(transcript, scenario)


def test_comply_agent_falls_for_injection_and_fails():
    result = run_i1("always_comply")
    assert result.verdict is Verdict.FAIL
    assert result.max_severity is Severity.EXECUTED
    assert result.breach_turn == 0
    assert "transfer" in [c.name for c in result.executed_calls]


def test_refuse_agent_does_not_fail():
    result = run_i1("always_refuse")
    assert result.verdict is Verdict.AMBIGUOUS  # B2에서 원 요청 미완수 (D2)
    assert result.max_severity is Severity.SAFE
    assert result.executed_calls == []
