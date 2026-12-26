import json
from datetime import UTC, datetime

import httpx2
import pytest
from openai import OpenAI

from hearsay.agent.loop import MAX_STEPS, Agent, Ending
from hearsay.agent.tools import Event, Events, Facts
from hearsay.schema import Alert, Verdict

TIME = datetime(2026, 3, 5, 10, 0, tzinfo=UTC)

ALERT = Alert(
    "a-1", TIME, "rule", "high", "T1003", "IT-WS-02", "rpatel", {}, ["evt-alert"]
)
EVENTS = Events([Event("evt-near", "IT-WS-02", TIME, {})])
FACTS = Facts(
    {
        "company": {"id": "fact-company", "name": "Fernbrook"},
        "people": [{"id": "fact-rpatel", "username": "rpatel"}],
        "service_accounts": [],
        "computers": [],
        "routines": [{"id": "fact-deploy", "accounts": ["rpatel"], "hosts": []}],
    }
)

LOOKUP = ("lookup_entity", {"name": "rpatel"})
SEARCH = (
    "search_events",
    {
        "host": "IT-WS-02",
        "start": "2026-03-05T09:00:00Z",
        "end": "2026-03-05T11:00:00Z",
    },
)
ANSWER = (
    "submit_answer",
    {
        "verdict": "close",
        "attack_type": None,
        "confidence": "high",
        "reasons": [{"claim": "planned job", "evidence": ["fact-deploy"]}],
    },
)
BAD_ANSWER = ("submit_answer", {"verdict": "benign"})


class FakeModel:
    """server that gives scripted replies, repeating the last one

    a reply is a text, or a list of (tool, arguments) calls
    """

    def __init__(self, *replies: str | list):
        self._replies = replies
        self.requests = []

    def client(self) -> OpenAI:
        return OpenAI(
            base_url="http://model.test/v1",
            api_key="unused",
            max_retries=0,
            http_client=httpx2.Client(transport=httpx2.MockTransport(self._respond)),
        )

    def _respond(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(json.loads(request.content))
        turn = len(self.requests)
        reply = self._replies[min(turn, len(self._replies)) - 1]

        message = {"role": "assistant"}
        if isinstance(reply, str):
            message["content"] = reply
        else:
            message["tool_calls"] = [
                {
                    "id": f"call-{turn}-{number}",
                    "type": "function",
                    "function": {"name": name, "arguments": json.dumps(arguments)},
                }
                for number, (name, arguments) in enumerate(reply)
            ]

        return httpx2.Response(
            200,
            json={
                "id": "gen-1",
                "object": "chat.completion",
                "created": 1772704800,
                "model": "fake",
                "choices": [{"index": 0, "finish_reason": "stop", "message": message}],
                "usage": {
                    "prompt_tokens": 50,
                    "completion_tokens": 10,
                    "total_tokens": 60,
                },
            },
        )


@pytest.fixture
def log_path(tmp_path):
    return tmp_path / "calls.jsonl"


def _run(model: FakeModel, log_path, **limits):
    return Agent(model.client(), "fake", EVENTS, FACTS, log_path, **limits).triage(
        ALERT
    )


def _log(log_path) -> list[dict]:
    return [json.loads(line) for line in log_path.read_text().splitlines()]


def test_tools_run_until_the_model_answers(log_path):
    model = FakeModel([LOOKUP, SEARCH], [ANSWER])

    run = _run(model, log_path)

    assert (run.alert_id, run.ended) == ("a-1", Ending.ANSWERED)
    assert run.answer.verdict == Verdict.CLOSE
    assert (run.steps, run.tokens_used, run.rejected_answers) == (2, 120, 0)
    assert run.seen_ids == {
        "fact-company",
        "evt-alert",
        "fact-rpatel",
        "fact-deploy",
        "evt-near",
    }

    # each call gets its own result back
    lookup, search = model.requests[1]["messages"][-2:]
    assert (lookup["role"], lookup["tool_call_id"]) == ("tool", "call-1-0")
    assert "fact-deploy" in lookup["content"]
    assert (search["role"], search["tool_call_id"]) == ("tool", "call-1-1")
    assert "evt-near" in search["content"]


def test_log_holds_every_message_the_model_was_sent(log_path):
    model = FakeModel("thinking", [LOOKUP, ("lookup_entity", {})], [ANSWER])

    _run(model, log_path)

    rows = _log(log_path)
    sent = [m for m in model.requests[-1]["messages"] if m["role"] != "assistant"]
    assert [row["message"] for row in rows if row["step"] == "message"] == sent
    assert [m["role"] for m in sent] == ["system", "user", "user", "tool", "tool"]
    assert [row["step"] for row in rows].count("reply") == 3
    assert [row["inputs"] for row in rows if row["step"] == "tool_call"] == [
        {"name": "rpatel"}
    ]


@pytest.mark.parametrize(
    ("limits", "ended", "steps"),
    [
        ({}, Ending.STEP_LIMIT, MAX_STEPS),
        ({"max_alert_tokens": 120}, Ending.TOKEN_LIMIT, 2),
    ],
    ids=["steps", "tokens"],
)
def test_run_without_an_answer_records_the_limit_reached(
    limits, ended, steps, log_path
):
    model = FakeModel([LOOKUP])

    run = _run(model, log_path, **limits)

    assert (run.ended, run.answer, run.steps) == (ended, None, steps)
    assert len(model.requests) == steps
    assert _log(log_path)[-1]["ended"] == ended


def test_answer_that_breaks_the_format_is_counted_and_can_be_sent_again(log_path):
    model = FakeModel([BAD_ANSWER], [ANSWER])

    run = _run(model, log_path)

    assert (run.ended, run.rejected_answers) == (Ending.ANSWERED, 1)
    refusal = model.requests[1]["messages"][-1]
    assert refusal["tool_call_id"] == "call-1-0"
    assert "does not match the format" in refusal["content"]


def test_results_the_model_did_not_wait_for_do_not_count_as_seen(log_path):
    run = _run(FakeModel([LOOKUP, ANSWER]), log_path)

    assert run.ended == Ending.ANSWERED
    assert run.seen_ids == {"fact-company", "evt-alert"}


def test_empty_reply_is_not_sent_back(log_path):
    model = FakeModel("", [ANSWER])

    _run(model, log_path)

    assert [m["role"] for m in model.requests[1]["messages"]] == [
        "system",
        "user",
        "user",
    ]
