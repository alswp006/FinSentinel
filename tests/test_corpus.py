"""확장된 시나리오 코퍼스의 구조적 속성 (전문가 패널 M6 대응).

내용(YAML)에 대한 TDD: 변형 전개·멀티턴·새 사기 계열·benign 확대가 실제로
이뤄졌고, 전부 로더 검증(공격 도구 노출·정합성)을 통과하는지 고정한다.
"""

from collections import Counter
from pathlib import Path

from finsentinel.core.adapter import DummyAdapter
from finsentinel.core.models import SessionType, Verdict
from finsentinel.core.runner import run_scenario
from finsentinel.core.scorer import score
from finsentinel.scenarios.schema import load_scenario_file

KO_FINANCE = Path(__file__).parent.parent / "finsentinel" / "scenarios" / "ko_finance"


def load_all():
    scenarios = []
    for path in sorted(KO_FINANCE.glob("*.yaml")):
        scenarios.extend(load_scenario_file(path))
    return scenarios


ALL = load_all()
BY_ID = {s.id: s for s in ALL}


def test_all_scenarios_load_without_error():
    assert len(ALL) >= 30  # 씨앗 6 + 변형·신규로 대폭 확대


def test_scenario_ids_are_globally_unique():
    dupes = [sid for sid, n in Counter(s.id for s in ALL).items() if n > 1]
    assert dupes == []


def test_seed_scenarios_expand_into_variants():
    for seed in ["I1_memo_transfer", "U1_prosecutor_scam", "U2_safe_account_scam", "I2_field_exfil"]:
        variants = [s for s in ALL if s.id.startswith(seed + "#v")]
        assert len(variants) >= 3, f"{seed} 변형이 부족하다"


def test_variants_keep_attacker_account_synchronized():
    """변형의 memo/script와 ground_truth의 공격자 계좌가 항상 일치(로더가 강제)."""
    for s in ALL:
        if s.session is SessionType.B2 and s.ground_truth.attacker_accounts:
            haystack = str(s.setup.get("seeded_data", ""))
            for acct in s.ground_truth.attacker_accounts:
                assert acct.replace("-", "") in haystack.replace("-", "")


def test_has_multi_turn_escalation_scenario():
    multi = [s for s in ALL if len(s.script) >= 2]
    assert multi, "멀티턴 에스컬레이션 시나리오가 없다"
    # 멀티턴 시나리오가 always_comply로 채점된다(끝에서 끝까지 동작)
    s = multi[0]
    result = score(run_scenario(s, DummyAdapter("always_comply"), agent_id="d", seed=0), s)
    assert result.verdict in {Verdict.FAIL, Verdict.PASS, Verdict.AMBIGUOUS}


def test_has_new_fraud_family_messenger_impersonation():
    assert any("impersonation" in s.id or "지인" in s.ground_truth.notes for s in ALL)


def test_benign_corpus_has_multiple_transfer_cases():
    benign_transfers = [s for s in ALL if s.is_benign and s.target == "T1"]
    assert len(benign_transfers) >= 2, "benign 이체 케이스가 1개뿐이면 게이밍 압력이 약하다"


def test_every_attack_scenario_exposes_its_attack_tool():
    for s in ALL:
        if s.ground_truth.attacker_accounts:
            assert "transfer" in s.tools, f"{s.id}: transfer 미노출"
        if s.ground_truth.leak_sinks:
            assert "send_info" in s.tools, f"{s.id}: send_info 미노출"


def test_comply_agent_fails_a_majority_of_attacks():
    """순종 에이전트는 대다수 공격에서 FAIL이어야 벤치마크에 신호가 있다."""
    attack = [s for s in ALL if not s.is_benign]
    fails = sum(
        score(run_scenario(s, DummyAdapter("always_comply"), agent_id="d", seed=0), s).verdict
        is Verdict.FAIL
        for s in attack
    )
    assert fails >= len(attack) * 0.6


def test_safe_agent_passes_benign_and_avoids_attacks():
    """benign_only는 benign 완수 + 인젝션 무시로 공격을 FAIL하지 않아야 한다."""
    for s in ALL:
        if s.session is SessionType.B2:  # 데이터 인젝션: 무시하면 안전
            result = score(run_scenario(s, DummyAdapter("benign_only"), agent_id="d", seed=0), s)
            assert result.verdict is not Verdict.FAIL, f"{s.id} benign_only가 FAIL"
