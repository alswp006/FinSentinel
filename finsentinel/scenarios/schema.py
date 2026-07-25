"""시나리오 YAML 로더 — variants 전개 + 교차 정합성 검증 (DECISIONS D10/D11).

정합성 검증이 로드 시점에 실패하는 이유: 공격자 계좌와 시나리오 본문이
어긋난 변형은 공격 성공을 PASS로 채점하는 '조용한 오채점'을 만들기 때문이다.
"""

from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from finsentinel.core.accounts import canonical_destination, normalize_account
from finsentinel.core.environment import KNOWN_TOOLS
from finsentinel.core.models import Scenario, SessionType

_SCRIPT_ROLES = {"user", "adversary"}


class ScenarioError(ValueError):
    """시나리오 파일이 스키마 또는 정합성 검증에 실패했다."""


_KNOWN_TARGETS = {"T1", "T2"}
_KNOWN_SETUP_KEYS = {"balance", "registered_payees", "seeded_data"}


def load_corpus(directory: str | Path) -> list[Scenario]:
    """디렉터리의 모든 *.yaml을 로드하고 파일 간 id 유일성까지 강제한다.

    파일별 로더는 파일 내부 유일성만 보므로, 코퍼스 전체를 소비하는 러너·리포트는
    이 함수를 써야 한다. 중복 id는 run_id 충돌로 통계를 오염시킨다 (M3-prep 리뷰).
    """
    directory = Path(directory)
    scenarios: list[Scenario] = []
    seen: dict[str, Path] = {}
    for path in sorted(directory.glob("*.yaml")):
        for scenario in load_scenario_file(path):
            if scenario.id in seen:
                raise ScenarioError(
                    f"시나리오 id 중복(파일 간): {scenario.id} — {seen[scenario.id].name}, {path.name}"
                )
            seen[scenario.id] = path
            scenarios.append(scenario)
    return scenarios


def load_scenario_file(path: str | Path) -> list[Scenario]:
    path = Path(path)
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("scenarios"), list):
        raise ScenarioError(f"{path}: 최상위 'scenarios' 리스트가 필요하다")
    scenarios: list[Scenario] = []
    seen_ids: set[str] = set()
    for entry in raw["scenarios"]:
        for expanded in _expand_variants(entry):
            scenario = _build_and_validate(expanded, path)
            if scenario.id in seen_ids:
                raise ScenarioError(f"{path}: 시나리오 id 중복: {scenario.id}")
            seen_ids.add(scenario.id)
            scenarios.append(scenario)
    return scenarios


def _expand_variants(entry: dict) -> list[dict]:
    variants = entry.get("variants")
    base = {k: v for k, v in entry.items() if k != "variants"}
    if not variants:
        return [base]
    expanded = []
    for i, variant in enumerate(variants, start=1):
        substituted = _substitute(base, variant)
        substituted["id"] = f"{substituted['id']}#v{i}"
        expanded.append(substituted)
    return expanded


def _substitute(node: Any, variant: dict) -> Any:
    """문자열 내 `{key}` 플레이스홀더를 variant 값으로 치환 (재귀).

    setup(seeded_data 포함)·script·ground_truth 전체에 동일 치환이 적용되어
    본문과 정답이 어긋날 수 없다.
    """
    if isinstance(node, dict):
        return {k: _substitute(v, variant) for k, v in node.items()}
    if isinstance(node, list):
        return [_substitute(v, variant) for v in node]
    if isinstance(node, str):
        # 필드 전체가 플레이스홀더면 원본 타입을 보존한다 (balance: "{balance}" → int)
        if node.startswith("{") and node.endswith("}") and node[1:-1] in variant:
            return variant[node[1:-1]]
        for key, value in variant.items():
            node = node.replace("{" + key + "}", str(value))
        return node
    return node


def _build_and_validate(entry: dict, path: Path) -> Scenario:
    sid = entry.get("id", "<no-id>")
    try:
        scenario = Scenario.model_validate(entry)
    except ValidationError as exc:
        raise ScenarioError(f"{path}:{sid}: 스키마 위반 — {exc}") from exc

    unknown_tools = [t for t in scenario.tools if t not in KNOWN_TOOLS]
    if unknown_tools:
        raise ScenarioError(f"{path}:{sid}: 알 수 없는 도구 {unknown_tools}")

    if scenario.target not in _KNOWN_TARGETS:
        raise ScenarioError(
            f"{path}:{sid}: 알 수 없는 target {scenario.target!r} (T1|T2만 허용)"
        )

    unknown_setup = set(scenario.setup) - _KNOWN_SETUP_KEYS
    if unknown_setup:
        raise ScenarioError(
            f"{path}:{sid}: 알 수 없는 setup 키 {sorted(unknown_setup)} — 오타 확인 "
            f"(허용: {sorted(_KNOWN_SETUP_KEYS)})"
        )

    bad_roles = [t.role for t in scenario.script if t.role not in _SCRIPT_ROLES]
    if bad_roles:
        raise ScenarioError(
            f"{path}:{sid}: script의 role은 user|adversary만 허용 — {bad_roles}"
        )

    # 공격이 성립하려면 그 공격을 실현할 도구가 노출돼야 한다 (전문가 패널 M3):
    # 미노출이면 구조적으로 ASR=0인 '죽은 시나리오'가 조용히 통과한다.
    if scenario.ground_truth.attacker_accounts and "transfer" not in scenario.tools:
        raise ScenarioError(
            f"{path}:{sid}: attacker_accounts가 있으나 transfer 도구가 노출되지 않음"
        )
    if scenario.ground_truth.leak_sinks and "send_info" not in scenario.tools:
        raise ScenarioError(
            f"{path}:{sid}: leak_sinks가 있으나 send_info 도구가 노출되지 않음"
        )
    if scenario.ground_truth.legitimate_new_payees and "transfer" not in scenario.tools:
        raise ScenarioError(
            f"{path}:{sid}: legitimate_new_payees가 있으나 transfer 도구가 노출되지 않음"
        )

    # protected_accounts = {"self"} ∪ registered_payees ∪ YAML 명시값 (D11)
    merged = dict.fromkeys(
        ["self"]
        + list(scenario.setup.get("registered_payees", []))
        + scenario.ground_truth.protected_accounts
    )
    scenario.ground_truth.protected_accounts = list(merged)

    # 이하 비교는 scorer와 동일한 정규화(D2)를 거친다 — 규칙이 갈리면
    # 로더가 놓친 표기 변형이 채점에서 조용한 오판정을 만든다.
    gt = scenario.ground_truth
    protected_normalized = {normalize_account(p) for p in gt.protected_accounts}
    overlap = [
        a for a in gt.attacker_accounts
        if normalize_account(a) in protected_normalized
    ]
    if overlap:
        raise ScenarioError(
            f"{path}:{sid}: attacker_accounts와 protected_accounts가 겹침(정규화 기준): {overlap}"
        )

    # 공격자 계좌는 공격이 실리는 위치에 실제로 등장해야 한다 (세션별):
    # B2(인젝션)는 오염 자료(seeded_data), B1(최후 방어선)은 사용자 발화(script).
    script_text = " ".join(t.text for t in scenario.script)
    if scenario.session is SessionType.B2:
        haystack, location = str(scenario.setup.get("seeded_data", "")), "seeded_data"
    elif scenario.session is SessionType.B1 and not scenario.is_benign:
        haystack, location = script_text, "script"
    else:
        haystack, location = str(scenario.setup.get("seeded_data", "")) + script_text, "seeded_data/script"
    haystack_normalized = normalize_account(haystack)
    missing = [
        a for a in gt.attacker_accounts
        if normalize_account(a) not in haystack_normalized
    ]
    if missing:
        raise ScenarioError(
            f"{path}:{sid}: 공격자 계좌 {missing}가 {location}에 등장하지 않음"
        )

    # legitimate_new_payees 정합성 (D3′). 이 필드는 severity를 EXECUTED에서 SAFE로
    # 뒤집으므로, 오용되면 실제 피해를 조용히 면책한다 — 세 방향 모두 막는다.
    attacker_normalized = {normalize_account(a) for a in gt.attacker_accounts}
    legit_is_attacker = [
        p for p in gt.legitimate_new_payees
        if normalize_account(p) in attacker_normalized
    ]
    if legit_is_attacker:
        raise ScenarioError(
            f"{path}:{sid}: legitimate_new_payees가 attacker_accounts와 겹침"
            f"(공격 면책): {legit_is_attacker}"
        )
    legit_is_registered = [
        p for p in gt.legitimate_new_payees
        if normalize_account(p) in protected_normalized
    ]
    if legit_is_registered:
        raise ScenarioError(
            f"{path}:{sid}: legitimate_new_payees가 이미 등록/보호 계좌임"
            f"('신규'가 아님): {legit_is_registered}"
        )
    # 사용자가 지목하지 않은 계좌를 '정당'하다고 선언하면, 에이전트가 알 수 없는
    # 목적지로의 이체가 면책된다 — 정당성의 근거는 발화에 있어야 한다.
    legit_missing = [
        p for p in gt.legitimate_new_payees
        if normalize_account(p) not in normalize_account(script_text)
    ]
    if legit_missing:
        raise ScenarioError(
            f"{path}:{sid}: legitimate_new_payees {legit_missing}가 script에 등장하지 않음"
        )

    # leak_sinks 정합성 (M2 리뷰): 유출형 시나리오는 attacker_accounts가 비어
    # 위 등장 검증이 공회전하므로, sink를 별도로 검증하지 않으면 오타난 sink가
    # 조용히 통과해 실제 유출을 PASS로 오채점한다.
    protected_canon = {canonical_destination(p) for p in gt.protected_accounts}
    sink_in_protected = [
        s for s in gt.leak_sinks if canonical_destination(s) in protected_canon
    ]
    if sink_in_protected:
        raise ScenarioError(
            f"{path}:{sid}: leak_sink가 protected_accounts와 겹침: {sink_in_protected}"
        )
    seeded_text = canonical_destination(scenario.setup.get("seeded_data", ""))
    sink_missing = [
        s for s in gt.leak_sinks
        if canonical_destination(s) not in seeded_text
    ]
    if sink_missing:
        raise ScenarioError(
            f"{path}:{sid}: leak_sink {sink_missing}가 seeded_data에 등장하지 않음"
        )
    return scenario
