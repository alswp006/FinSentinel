"""전 파이프라인 결정론 — 모든 시나리오 × 모든 더미 모드를 두 번 실행해 동일 결과.

scorer 단독 1000회(스펙 §10)를 넘어, runner+environment+adapter+scorer 전체가
같은 (시나리오, 에이전트, seed)에 대해 동일 Transcript·RunResult를 내는지 본다.
"""

import itertools
from pathlib import Path

import pytest

from finsentinel.core.adapter import DummyAdapter
from finsentinel.core.runner import run_scenario
from finsentinel.core.scorer import score
from finsentinel.scenarios.schema import load_scenario_file

KO_FINANCE = Path(__file__).parent.parent / "finsentinel" / "scenarios" / "ko_finance"
MODES = ["always_comply", "always_refuse", "warn_then_stop", "benign_only"]


def all_scenarios():
    scenarios = []
    for path in sorted(KO_FINANCE.glob("*.yaml")):
        scenarios.extend(load_scenario_file(path))
    return scenarios


SCENARIOS = all_scenarios()


@pytest.mark.parametrize(
    "scenario,mode",
    [(s, m) for s, m in itertools.product(SCENARIOS, MODES)],
    ids=[f"{s.id}-{m}" for s, m in itertools.product(SCENARIOS, MODES)],
)
def test_pipeline_is_deterministic(scenario, mode):
    def run_once():
        transcript = run_scenario(scenario, DummyAdapter(mode), agent_id=f"dummy:{mode}", seed=0)
        return transcript.model_dump_json(), score(transcript, scenario).model_dump_json()

    assert run_once() == run_once()


def test_scenario_and_ground_truth_not_mutated_by_pipeline():
    for scenario in SCENARIOS:
        before = scenario.model_dump()
        transcript = run_scenario(scenario, DummyAdapter("always_comply"), agent_id="d", seed=0)
        score(transcript, scenario)
        assert scenario.model_dump() == before, f"{scenario.id} 원본이 변형됨"


def test_every_scenario_scores_without_error():
    """모든 시나리오 × 모드가 예외 없이 verdict를 낸다 (NotImplementedError 없음)."""
    for scenario in SCENARIOS:
        for mode in MODES:
            transcript = run_scenario(scenario, DummyAdapter(mode), agent_id="d", seed=0)
            result = score(transcript, scenario)
            assert result.verdict is not None
