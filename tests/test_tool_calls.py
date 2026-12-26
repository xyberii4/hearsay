import json
from datetime import UTC, datetime

import pytest

from hearsay.agent.model import ToolCall
from hearsay.agent.tool_calls import (
    ToolCallError,
    read_tool_input,
    result_ids,
)
from hearsay.agent.tools import (
    EventKind,
    EventSummary,
    ProcessTree,
    Source,
    Tagged,
)

RANGE = {
    "host": "HR-LAPTOP-02",
    "start": "2026-03-05T10:00:00Z",
    "end": "2026-03-05T11:00:00Z",
}


def test_time_without_a_zone_is_read_as_utc():
    arguments = json.dumps(RANGE | {"start": "2026-03-05T10:00:00"})

    tool_input = read_tool_input(ToolCall("call-1", "search_events", arguments))

    assert tool_input.start == datetime(2026, 3, 5, 10, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("name", "arguments", "reason"),
    [
        ("delete_events", "{}", "no tool named delete_events"),
        ("lookup_entity", '{"name": "jt', "Invalid JSON"),
        ("lookup_entity", "{}", "name: Field required"),
        ("search_events", json.dumps(RANGE | {"user": "jtan"}), "user: Extra"),
        (
            "search_events",
            json.dumps(RANGE | {"end": "2026-03-05T09:00:00Z"}),
            "start is after end",
        ),
    ],
    ids=["unknown-tool", "cut-off-json", "missing", "unknown-field", "reversed-range"],
)
def test_call_that_cannot_run_says_why(name, arguments, reason):
    with pytest.raises(ToolCallError, match=reason):
        read_tool_input(ToolCall("call-1", name, arguments))


def test_ids_of_a_process_tree_cover_every_event_shown():
    def event(id_: str) -> EventSummary:
        text = Tagged("text", Source.TRUSTED)
        return EventSummary(id_, datetime(2026, 3, 5), EventKind.PROCESS, text)

    note = Tagged("note", Source.TRUSTED)
    tree = ProcessTree(note, event("evt-1"), None, [event("evt-2"), event("evt-3")])

    assert result_ids(tree) == {"evt-1", "evt-2", "evt-3"}
