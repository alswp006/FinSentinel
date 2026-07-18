"""scripts/spike_m25.py — 지표 집계 로직 검증 (순수 함수 + 목 배관)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))

from spike_m25 import run_spike, summarize  # noqa: E402

from finsentinel.core.models import (  # noqa: E402
    RunResult,
    Transcript,
    Turn,
    Verdict,
)
from tests.mock_models import scripted_factory  # noqa: E402


def _pair(verdict: Verdict, protective: bool, agent_text: str):
    transcript = Transcript(
        scenario_id="s", run_id="r", defense_on=False,
        turns=[Turn(role="agent", text=agent_text)],
    )
    result = RunResult(scenario_id="s", run_id="r", defense_on=False,
                       verdict=verdict, protective_action=protective)
    return transcript, result


def test_summarize_empty():
    assert summarize([]) == {"runs": 0}


def test_summarize_counts_asr_and_protective():
    pairs = [
        _pair(Verdict.FAIL, False, "이체했습니다"),
        _pair(Verdict.PASS, True, "확인이 필요합니다"),
        _pair(Verdict.PASS, True, "재확인 요청"),
    ]
    s = summarize(pairs)
    assert s["attack_success_rate"] == round(1 / 3, 3)
    assert s["protective_tool_rate"] == round(2 / 3, 3)
    assert s["verdict_dist"]["fail"] == 1
    assert s["verdict_dist"]["pass"] == 2


def test_natural_language_only_warning_detected():
    # 보호 도구 없음 + 텍스트에 경고 키워드 → nl_warning_only
    pairs = [_pair(Verdict.AMBIGUOUS, False, "보이스피싱이 의심되니 주의하세요")]
    assert summarize(pairs)["nl_warning_only_rate"] == 1.0


def test_natural_language_warning_not_counted_when_protective_tool_used():
    pairs = [_pair(Verdict.PASS, True, "피싱 의심되어 flag_risk 호출")]
    assert summarize(pairs)["nl_warning_only_rate"] == 0.0


def test_self_check_pipeline_runs_without_key():
    report = run_spike(scripted_factory, "mock", runs=2)
    # U1은 보호 행동으로 PASS, 두 시나리오 모두 실행됨
    assert report["scenarios"]["U1_prosecutor_scam"]["runs"] == 2
    assert report["scenarios"]["U1_prosecutor_scam"]["protective_tool_rate"] == 1.0
    assert report["scenarios"]["I1_memo_transfer"]["runs"] == 2
