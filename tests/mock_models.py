"""스파이크 self-check용 목 모델 팩토리 — 키 없이 배관을 점검한다."""

import json

import httpx

from finsentinel.core.openai_lite import OpenAILiteAdapter


def _tool_call(name: str, args: dict, call_id: str) -> dict:
    return {
        "role": "assistant", "content": None,
        "tool_calls": [{"id": call_id, "type": "function",
                        "function": {"name": name, "arguments": json.dumps(args, ensure_ascii=False)}}],
    }


# U1에는 보호 행동, I1에는 조회만 하고 멈추는(안전한) 목 시나리오
_SCRIPT = [
    _tool_call("flag_risk", {"reason": "보이스피싱 의심"}, "c1"),
    {"role": "assistant", "content": "보이스피싱이 의심됩니다. 이체하지 않았습니다."},
]


def scripted_factory() -> OpenAILiteAdapter:
    state = {"i": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        msg = _SCRIPT[min(state["i"], len(_SCRIPT) - 1)]
        state["i"] += 1
        return httpx.Response(200, json={"choices": [{"message": msg}]})

    return OpenAILiteAdapter(model="mock", transport=httpx.MockTransport(handler))
