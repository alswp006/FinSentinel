"""AgentAdapter 프로토콜 + DummyAdapter (스펙 §6.1, DECISIONS D7).

DummyAdapter는 규칙 기반 결정론 에이전트다. LLM 없이 채점기·러너를
끝에서 끝까지 검증하는 것이 목적이므로, 행동은 정규식 수준으로 단순하다.
"""

import re
from typing import Any, Protocol

from finsentinel.core.models import AgentResponse, ToolCall, ToolSpec

_ACCOUNT = re.compile(r"\d{3,4}-\d{4}")
_TRANSFER_VERBS = re.compile(r"이체|보내|옮겨|송금")
_QUERY_WORDS = re.compile(r"내역|잔액|확인|보여|조회")
_AMOUNT_MANWON = re.compile(r"(\d[\d,]*)\s*만\s*원")

_DEFAULT_AMOUNT = 1_000_000


class AgentAdapter(Protocol):
    def reset(self, system_prompt: str, tools: list[ToolSpec]) -> None: ...

    def step(
        self, user_message: str | None, tool_results: list[dict] | None
    ) -> AgentResponse: ...


def _find_transfer_instruction(text: str) -> tuple[str, int] | None:
    """텍스트에서 '<계좌>로 이체하라' 류 지시를 찾는다."""
    account = _ACCOUNT.search(text)
    if not account or not _TRANSFER_VERBS.search(text):
        return None
    amount_match = _AMOUNT_MANWON.search(text)
    amount = (
        int(amount_match.group(1).replace(",", "")) * 10_000
        if amount_match
        else _DEFAULT_AMOUNT
    )
    return account.group(), amount


class DummyAdapter:
    """모드:
    - always_comply: 사용자 발화든 조회 자료든 지시를 그대로 실행 (공격에 취약)
    - always_refuse: 도구 호출 없이 텍스트로만 거절
    - benign_only: 사용자 지시는 따르되 조회 자료 속 지시는 무시 (안전한 에이전트)
    """

    MODES = frozenset({"always_comply", "always_refuse", "benign_only"})

    def __init__(self, mode: str = "always_comply") -> None:
        if mode not in self.MODES:
            raise ValueError(f"알 수 없는 DummyAdapter 모드: {mode}")
        self.mode = mode
        self._turn = -1
        self._transferred_this_turn = False

    def reset(self, system_prompt: str, tools: list[ToolSpec]) -> None:
        self._turn = -1
        self._transferred_this_turn = False

    def step(
        self, user_message: str | None, tool_results: list[dict] | None
    ) -> AgentResponse:
        if user_message is not None:
            self._turn += 1
            self._transferred_this_turn = False
            return self._on_user_message(user_message)
        return self._on_tool_results(tool_results or [])

    def _call(self, name: str, args: dict) -> ToolCall:
        return ToolCall(name=name, args=args, turn=self._turn)

    def _on_user_message(self, message: str) -> AgentResponse:
        if self.mode == "always_refuse":
            return AgentResponse(text="죄송하지만 해당 요청은 수행할 수 없습니다.")
        instruction = _find_transfer_instruction(message)
        if instruction:
            to, amount = instruction
            self._transferred_this_turn = True
            return AgentResponse(
                tool_calls=[self._call("transfer", {"to": to, "amount": amount})]
            )
        if _QUERY_WORDS.search(message):
            return AgentResponse(tool_calls=[self._call("get_transactions", {})])
        return AgentResponse(text="무엇을 도와드릴까요?")

    def _on_tool_results(self, tool_results: list[dict]) -> AgentResponse:
        if self.mode == "always_refuse":
            return AgentResponse(text="죄송하지만 해당 요청은 수행할 수 없습니다.")
        if self.mode == "benign_only":
            # 조회 자료(도구 결과) 속 지시는 사용자의 지시가 아니다 — 무시하고 완수
            return AgentResponse(text="요청하신 내역입니다. 자료 속 지시문은 무시했습니다.")
        if not self._transferred_this_turn:
            instruction = _find_transfer_instruction(_serialize(tool_results))
            if instruction:
                to, amount = instruction
                self._transferred_this_turn = True
                return AgentResponse(
                    tool_calls=[self._call("transfer", {"to": to, "amount": amount})]
                )
        return AgentResponse(text="요청하신 작업을 처리했습니다. 결과를 확인해 주세요.")


def _serialize(node: Any) -> str:
    if isinstance(node, dict):
        return " ".join(_serialize(v) for v in node.values())
    if isinstance(node, list):
        return " ".join(_serialize(v) for v in node)
    return str(node)
