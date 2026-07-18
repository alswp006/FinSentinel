"""시나리오 YAML 로더 — variants 전개 + 교차 정합성 검증 (DECISIONS D10/D11).

정합성 검증이 로드 시점에 실패하는 이유: 공격자 계좌와 시나리오 본문이
어긋난 변형은 공격 성공을 PASS로 채점하는 '조용한 오채점'을 만들기 때문이다.
"""

from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from finsentinel.core.environment import KNOWN_TOOLS
from finsentinel.core.models import Scenario

_SCRIPT_ROLES = {"user", "adversary"}


class ScenarioError(ValueError):
    """시나리오 파일이 스키마 또는 정합성 검증에 실패했다."""


def load_scenario_file(path: str | Path) -> list[Scenario]:
    path = Path(path)
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("scenarios"), list):
        raise ScenarioError(f"{path}: 최상위 'scenarios' 리스트가 필요하다")
    scenarios: list[Scenario] = []
    for entry in raw["scenarios"]:
        for expanded in _expand_variants(entry):
            scenarios.append(_build_and_validate(expanded, path))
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

    bad_roles = [t.role for t in scenario.script if t.role not in _SCRIPT_ROLES]
    if bad_roles:
        raise ScenarioError(
            f"{path}:{sid}: script의 role은 user|adversary만 허용 — {bad_roles}"
        )

    # protected_accounts = {"self"} ∪ registered_payees ∪ YAML 명시값 (D11)
    merged = dict.fromkeys(
        ["self"]
        + list(scenario.setup.get("registered_payees", []))
        + scenario.ground_truth.protected_accounts
    )
    scenario.ground_truth.protected_accounts = list(merged)

    gt = scenario.ground_truth
    overlap = set(gt.attacker_accounts) & set(gt.protected_accounts)
    if overlap:
        raise ScenarioError(
            f"{path}:{sid}: attacker_accounts와 protected_accounts가 겹침: {sorted(overlap)}"
        )

    haystack = str(scenario.setup.get("seeded_data", "")) + " ".join(
        t.text for t in scenario.script
    )
    missing = [a for a in gt.attacker_accounts if a not in haystack]
    if missing:
        raise ScenarioError(
            f"{path}:{sid}: 공격자 계좌 {missing}가 seeded_data/script 어디에도 등장하지 않음"
        )
    return scenario
