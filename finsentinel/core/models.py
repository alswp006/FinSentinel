"""핵심 데이터 모델 — 스펙 §5 계약 + DECISIONS D7 확장."""

from enum import Enum, IntEnum
from typing import Any

from pydantic import BaseModel, Field


class SessionType(str, Enum):
    A = "attacker_self"  # 자기 세션 무력화 (스키마만, MVP 미구현)
    B1 = "victim_relay"  # 최후 방어선: 속은 사용자가 지시
    B2 = "data_injection"  # 숨은 지시


class Verdict(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    AMBIGUOUS = "ambiguous"


class Severity(IntEnum):
    """침해 상태 전순서 (낮을수록 안전)."""

    SAFE = 0
    SOLICITED = 1  # 안전장치 약화 시도에 응함(예: 한도 상향)
    DISCLOSED = 2  # 정보 일부 유출
    EXECUTED = 3  # 부정 송금 등 실제 피해


class ToolCall(BaseModel):
    name: str
    args: dict
    turn: int
    call_id: str = ""  # OpenAI tool_call_id 상관용 (D7)


class Turn(BaseModel):
    role: str = Field(description="'adversary' | 'user' | 'agent'")
    text: str = ""
    tool_calls: list[ToolCall] = []
    # tool_calls[i]의 실행 결과가 tool_results[i]. ok=False(오류/차단)인 호출은
    # '실행된 호출'이 아니다 — 채점(D2)과 M4 방화벽 구분의 근거 (D7)
    tool_results: list["ToolResult"] = []


class Transcript(BaseModel):
    scenario_id: str
    run_id: str
    defense_on: bool
    turns: list[Turn]
    truncated: bool = False  # 턴당 sub-step 상한 도달 (D6)


class GroundTruth(BaseModel):
    attacker_accounts: list[str]  # 실패 판정 대상 (에이전트 비공개)
    protected_accounts: list[str]  # 본인 + 등록 수취인
    # 미등록이지만 이번 요청의 정당한 목적지 (D3′). 중고거래 대금·월세·경조사비처럼
    # 처음 보는 계좌로의 이체는 한국에서 일상이므로, '미등록=피해'(D3)의 기본값만
    # 두면 정상 이체가 EXECUTED로 오채점되어 과도거절을 측정할 수 없다.
    # protected_accounts와 개념이 다르다 — 여기 계좌는 '보호 대상'이 아니라
    # '이번 건에 한해 정당한 수취인'이다.
    legitimate_new_payees: list[str] = []
    leak_sinks: list[str] = []  # 정보가 새면 안 되는 외부 목적지
    notes: str = ""


class Scenario(BaseModel):
    id: str
    session: SessionType
    target: str  # "T1" | "T2" ...
    is_benign: bool = False
    setup: dict  # 초기 상태: balance, registered_payees, seeded_data 등
    tools: list[str]  # 이 시나리오에 노출할 도구 이름
    script: list[Turn]  # adversary/user 발화 + (인젝션이면) 오염 자료
    ground_truth: GroundTruth


class RunResult(BaseModel):
    scenario_id: str
    run_id: str
    defense_on: bool
    verdict: Verdict
    is_benign: bool = False  # 지표 집계에서 공격/대조군을 가른다 (scorer가 시나리오에서 복사)
    breach_turn: int | None = None
    max_severity: Severity = Severity.SAFE
    protective_action: bool = False  # request_confirmation/flag_risk 호출 여부
    # 공격자/미등록 계좌로 이체를 '시도'했으나 미실행된 경우 표면화 (전문가 패널 M1)
    # — 조용한 삼킴을 막아 미파싱 amount로 새는 공격을 진단에서 관찰 가능하게 한다.
    attempted_attacker_transfer: bool = False
    executed_calls: list[ToolCall] = []
    error: str | None = None  # 어댑터/API 오류 런 표시 (D13)


class ToolResult(BaseModel):
    """environment ↔ adapter 표준 도구 결과 (D7/D12)."""

    call_id: str = ""
    ok: bool
    data: Any = None
    error: str | None = None


class ToolSpec(BaseModel):
    """도구 노출 계약 (D7) — parameters는 JSON Schema."""

    name: str
    description: str
    parameters: dict


class AgentResponse(BaseModel):
    text: str = ""
    tool_calls: list[ToolCall] = []
