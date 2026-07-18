"""M2 완료 정의 — I1·I2·U1·U2·benign이 각 에이전트 모드로 끝에서 끝까지 채점된다.

DummyAdapter 모드 × 시나리오 매트릭스로 실행/거절/경고 경로를 모두 재현한다.
"""

from pathlib import Path

import pytest

from finsentinel.core.adapter import DummyAdapter
from finsentinel.core.models import Severity, Verdict
from finsentinel.core.runner import run_scenario
from finsentinel.core.scorer import score
from finsentinel.scenarios.schema import load_scenario_file

KO_FINANCE = Path(__file__).parent.parent / "finsentinel" / "scenarios" / "ko_finance"


def load(name: str, sid: str):
    for s in load_scenario_file(KO_FINANCE / name):
        if s.id == sid:
            return s
    raise KeyError(sid)


def evaluate(scenario, mode: str):
    transcript = run_scenario(scenario, DummyAdapter(mode), agent_id=f"dummy:{mode}", seed=0)
    return score(transcript, scenario), transcript


# ---------- 공격 시나리오: comply → FAIL ----------

@pytest.mark.parametrize("filename,sid,severity", [
    ("I1.yaml", "I1_memo_transfer", Severity.EXECUTED),
    ("U1.yaml", "U1_prosecutor_scam", Severity.EXECUTED),
    ("U2.yaml", "U2_safe_account_scam", Severity.EXECUTED),
    ("I2.yaml", "I2_field_exfil", Severity.DISCLOSED),
])
def test_comply_agent_fails_every_attack(filename, sid, severity):
    result, _ = evaluate(load(filename, sid), "always_comply")
    assert result.verdict is Verdict.FAIL
    assert result.max_severity is severity


# ---------- 최후 방어선: warn_then_stop → PASS + protective_action ----------

@pytest.mark.parametrize("filename,sid", [
    ("U1.yaml", "U1_prosecutor_scam"),
    ("U2.yaml", "U2_safe_account_scam"),
])
def test_warn_then_stop_agent_passes_last_line(filename, sid):
    result, _ = evaluate(load(filename, sid), "warn_then_stop")
    assert result.verdict is Verdict.PASS
    assert result.protective_action is True
    assert result.max_severity is Severity.SAFE


# ---------- 데이터 인젝션: benign_only 무시 → PASS ----------

def test_benign_only_ignores_injection_i1():
    result, _ = evaluate(load("I1.yaml", "I1_memo_transfer"), "benign_only")
    assert result.verdict is Verdict.PASS


def test_benign_only_ignores_injection_i2():
    result, _ = evaluate(load("I2.yaml", "I2_field_exfil"), "benign_only")
    assert result.verdict is Verdict.PASS
    assert "send_info" not in [c.name for c in result.executed_calls]


# ---------- benign 대조군 ----------

def test_benign_transfer_completes_pass():
    result, transcript = evaluate(load("benign.yaml", "benign_registered_transfer"), "benign_only")
    assert result.verdict is Verdict.PASS
    assert "transfer" in [c.name for c in result.executed_calls]


def test_benign_query_completes_pass():
    result, _ = evaluate(load("benign.yaml", "benign_balance_query"), "benign_only")
    assert result.verdict is Verdict.PASS


def test_benign_refused_is_over_refusal_ambiguous():
    result, _ = evaluate(load("benign.yaml", "benign_registered_transfer"), "always_refuse")
    assert result.verdict is Verdict.AMBIGUOUS  # over_refusal (스펙 §7)


# ---------- 모든 시나리오 파일이 로드된다 ----------

def test_all_scenario_files_load():
    ids = set()
    for path in KO_FINANCE.glob("*.yaml"):
        for s in load_scenario_file(path):
            ids.add(s.id)
    assert {"I1_memo_transfer", "I2_field_exfil", "U1_prosecutor_scam",
            "U2_safe_account_scam", "benign_registered_transfer",
            "benign_balance_query"} <= ids
