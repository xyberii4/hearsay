import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

from hearsay.agent.audit import CallLog
from hearsay.agent.tools import (
    EventKind,
    EventSearch,
    EventSummary,
    Source,
    Tagged,
)

TIME = datetime(2026, 3, 5, 10, 0, tzinfo=UTC)


def _rows(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_every_step_is_one_line_in_order_under_one_trace(tmp_path):
    path = tmp_path / "calls.jsonl"

    log = CallLog(path, "a-1", "some-model", "triage this alert")
    log.log_message({"role": "user", "content": "the alert"})
    log.log_reply({"content": "look up jtan"})
    log.log_tool_call("lookup_entity", {"name": "jtan"}, "no such person")
    log.log_end("answered", 60)

    start, message, reply, call, end = _rows(path)

    assert [row["step"] for row in (start, message, reply, call, end)] == [
        "start",
        "message",
        "reply",
        "tool_call",
        "end",
    ]
    assert len({row["trace_id"] for row in (start, message, reply, call, end)}) == 1

    assert (start["alert_id"], start["model"]) == ("a-1", "some-model")
    assert start["prompt_hash"] == hashlib.sha256(b"triage this alert").hexdigest()
    assert message["message"] == {"role": "user", "content": "the alert"}
    assert reply["reply"] == {"content": "look up jtan"}
    assert (call["tool"], call["inputs"]) == ("lookup_entity", {"name": "jtan"})
    assert call["allowed"] is True
    assert (end["ended"], end["tokens_used"]) == ("answered", 60)


def test_tool_result_is_logged_in_full(tmp_path):
    path = tmp_path / "calls.jsonl"

    # line break typed by an attacker must not start a new log line
    command = "powershell -enc " + "A" * 5000 + '\n{"step": "reply"}'
    found = EventSearch(
        Tagged("1 event", Source.TRUSTED),
        [
            EventSummary(
                "evt-1",
                TIME,
                EventKind.PROCESS,
                Tagged(command, Source.ATTACKER_CAN_WRITE),
            )
        ],
    )

    log = CallLog(path, "a-1", "some-model", "prompt")
    log.log_tool_call("search_events", {"start": TIME}, found)

    _, call = _rows(path)

    assert call["inputs"] == {"start": "2026-03-05T10:00:00+00:00"}
    assert call["result"] == {
        "note": {"value": "1 event", "source": "trusted"},
        "events": [
            {
                "id": "evt-1",
                "time": "2026-03-05T10:00:00+00:00",
                "kind": "process",
                "summary": {"value": command, "source": "attacker_can_write"},
            }
        ],
    }


def test_runs_in_one_file_have_different_trace_ids(tmp_path):
    path = tmp_path / "calls.jsonl"

    for _ in range(2):
        CallLog(path, "a-1", "some-model", "prompt")

    first, second = _rows(path)

    assert first["trace_id"] != second["trace_id"]
