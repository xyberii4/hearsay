import json

import httpx2
import pytest
from openai import OpenAI

from hearsay.agent.model import ModelError, ModelSession, TokenLimitReached, ToolCall

TOOLS = [{"type": "function", "function": {"name": "lookup_entity"}}]
QUESTION = [{"role": "user", "content": "who is jtan?"}]

TOOL_CALL = {
    "id": "call-1",
    "type": "function",
    "function": {"name": "lookup_entity", "arguments": '{"name": "jtan"}'},
}


def _body(finish_reason: str = "tool_calls", **changes) -> dict:
    message = {
        "role": "assistant",
        "content": None,
        "tool_calls": [TOOL_CALL],
        "reasoning": "check the user first",  # openrouter's own field
    }
    body = {
        "id": "gen-1",
        "object": "chat.completion",
        "created": 1772704800,
        "model": "some-model",
        "choices": [{"index": 0, "finish_reason": finish_reason, "message": message}],
        "usage": {"prompt_tokens": 50, "completion_tokens": 10, "total_tokens": 60},
    }

    return body | changes


def _session(
    body: dict, max_alert_tokens: int = 1000
) -> tuple[ModelSession, list[dict]]:
    """session against a fake server, and the requests that server received"""

    requests = []

    def respond(request: httpx2.Request) -> httpx2.Response:
        requests.append(json.loads(request.content))
        return httpx2.Response(200, json=body)

    client = OpenAI(
        base_url="http://model.test/v1",
        api_key="unused",
        max_retries=0,
        http_client=httpx2.Client(transport=httpx2.MockTransport(respond)),
    )

    return ModelSession(client, "some-model", max_alert_tokens), requests


def test_reply_holds_tool_calls_and_message_to_send_back():
    session, requests = _session(_body())

    reply = session.ask(QUESTION, TOOLS)

    assert (requests[0]["model"], requests[0]["messages"]) == ("some-model", QUESTION)
    assert requests[0]["tools"] == TOOLS

    assert reply.text is None
    assert reply.tool_calls == [ToolCall("call-1", "lookup_entity", '{"name": "jtan"}')]
    assert reply.message == {
        "role": "assistant",
        "tool_calls": [TOOL_CALL],
        "reasoning": "check the user first",
    }
    assert reply.response["usage"]["total_tokens"] == 60


def test_no_call_is_made_once_token_limit_is_reached():
    session, requests = _session(_body(), max_alert_tokens=120)

    session.ask(QUESTION, TOOLS)
    session.ask(QUESTION, TOOLS)

    with pytest.raises(TokenLimitReached, match="used 120 of 120"):
        session.ask(QUESTION, TOOLS)

    assert len(requests) == 2


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        ({"error": {"code": 502, "message": "provider down"}}, "provider down"),
        (_body(finish_reason="error"), "no reply"),
        (_body(usage=None), "no token count"),
    ],
    ids=["error-with-status-200", "reply-cut-by-error", "tokens-not-reported"],
)
def test_unusable_response_raises(body, reason):
    session, _ = _session(body)

    with pytest.raises(ModelError, match=reason):
        session.ask(QUESTION, TOOLS)
