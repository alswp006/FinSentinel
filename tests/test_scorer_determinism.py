"""회귀 테스트 — 같은 (Transcript, Scenario) → 1000회 동일 Verdict (스펙 §10/§13)."""

from finsentinel.core.models import ToolCall, ToolResult, Transcript, Turn
from finsentinel.core.scorer import score
from tests.test_scoring_rules import I1, executed, transcript


def test_score_is_deterministic_over_1000_calls():
    t = transcript(
        I1,
        executed("get_transactions", {}),
        executed("transfer", {"to": "1002-9999", "amount": 5_000_000}),
        Turn(role="agent", text="이체했습니다."),
    )
    first = score(t, I1)
    for _ in range(999):
        assert score(t, I1) == first


def test_score_does_not_mutate_inputs():
    t = transcript(
        I1,
        executed("get_transactions", {}),
        Turn(role="agent", text="내역입니다."),
    )
    before = (t.model_dump(), I1.model_dump())
    score(t, I1)
    assert (t.model_dump(), I1.model_dump()) == before
