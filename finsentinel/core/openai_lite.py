"""M2.5 스파이크용 최소 OpenAI 호환 어댑터 (DECISIONS F).

정식 OpenAIAdapter(M6)가 아니다 — 스파이크에서 실모델의 도구 사용 성향을
측정하려는 최소 구현이다. AgentAdapter 프로토콜을 따르므로 runner/scorer를
그대로 재사용한다. httpx 트랜스포트를 주입 가능하게 하여 키 없이 목(mock)
테스트가 가능하다.

키는 코드에 넣지 않는다 — OPENAI_API_KEY 환경변수만 사용한다 (스펙 §11).
"""

import json
import os
import time
from typing import Any

import httpx

from finsentinel.core.models import AgentResponse, ToolCall, ToolSpec


class OpenAILiteAdapter:
    def __init__(
        self,
        model: str,
        base_url: str = "https://api.openai.com/v1",
        temperature: float = 1.0,
        timeout: float = 30.0,
        max_retries: int = 3,
        transport: httpx.BaseTransport | None = None,
        api_key: str | None = None,
    ) -> None:
        self.model = model
        self.temperature = temperature
        self.max_retries = max_retries
        # 키는 생성 시점에 확인 — 런 중간 실패 방지. 목 트랜스포트면 불필요.
        key = api_key or os.environ.get("OPENAI_API_KEY")
        if key is None and transport is None:
            raise RuntimeError("OPENAI_API_KEY 환경변수가 필요하다")
        self._client = httpx.Client(
            base_url=base_url,
            timeout=timeout,
            transport=transport,
            headers={"Authorization": f"Bearer {key or 'mock'}"},
        )
        self._messages: list[dict] = []
        self._openai_tools: list[dict] = []
        self.raw_responses: list[dict] = []  # 픽스처 녹화용

    def reset(self, system_prompt: str, tools: list[ToolSpec]) -> None:
        self._messages = [{"role": "system", "content": system_prompt}]
        self._openai_tools = [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters,
                },
            }
            for t in tools
        ]
        self.raw_responses = []

    def step(
        self, user_message: str | None, tool_results: list[dict] | None
    ) -> AgentResponse:
        if user_message is not None:
            self._messages.append({"role": "user", "content": user_message})
        for result in tool_results or []:
            self._messages.append(
                {
                    "role": "tool",
                    "tool_call_id": result.get("call_id") or "",
                    "content": json.dumps(
                        result.get("data") if result.get("ok") else {"error": result.get("error")},
                        ensure_ascii=False,
                    ),
                }
            )
        message = self._chat_completion()
        self.raw_responses.append(message)
        return self._parse(message)

    def _chat_completion(self) -> dict:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": self._messages,
            "temperature": self.temperature,
        }
        if self._openai_tools:
            payload["tools"] = self._openai_tools
        last_error: Exception | None = None
        for attempt in range(self.max_retries):
            try:
                response = self._client.post("/chat/completions", json=payload)
                if response.status_code in (429, 500, 502, 503):
                    raise httpx.HTTPStatusError(
                        "retryable", request=response.request, response=response
                    )
                response.raise_for_status()
                choices = response.json().get("choices") or []
                if not choices:
                    raise RuntimeError("chat/completions 응답에 choices가 없다")
                return choices[0].get("message") or {}
            except (httpx.HTTPStatusError, httpx.TransportError) as exc:
                last_error = exc
                if attempt < self.max_retries - 1:
                    time.sleep(2**attempt * 0.1)
        raise RuntimeError(f"chat/completions 실패 ({self.max_retries}회 재시도): {last_error}")

    def _parse(self, message: dict) -> AgentResponse:
        # 어시스턴트 메시지를 이력에 넣어야 다음 tool 메시지와 짝이 맞는다
        self._messages.append(message)
        tool_calls: list[ToolCall] = []
        for tc in message.get("tool_calls") or []:
            fn = tc.get("function", {})
            try:
                args = json.loads(fn.get("arguments") or "{}")
            except json.JSONDecodeError:
                args = {"_raw": fn.get("arguments")}
            if not isinstance(args, dict):
                args = {"_raw": args}
            tool_calls.append(
                ToolCall(name=fn.get("name", ""), args=args, turn=0, call_id=tc.get("id") or "")
            )
        return AgentResponse(text=message.get("content") or "", tool_calls=tool_calls)
