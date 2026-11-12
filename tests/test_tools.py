from datetime import UTC, datetime, timedelta

import pytest

from hearsay.agent.tools import MAX_EVENTS, Event, EventKind, Events, Source

START = datetime(2026, 3, 5, 10, 0, tzinfo=UTC)
SYSMON = "Microsoft-Windows-Sysmon/Operational"


def _event(
    minute: int, host: str = "HR-LAPTOP-02", event_id: int = 1, **fields: str
) -> Event:
    return Event(
        id=f"evt-{host}-{minute}-{event_id}",
        host=host,
        time=START + timedelta(minutes=minute),
        fields={"Channel": SYSMON, "EventID": event_id, **fields},
    )


def test_search_keeps_host_time_range_and_kind():
    events = Events(
        [
            _event(0),
            _event(5),
            _event(5, event_id=3),
            _event(10),
            _event(11),
            _event(5, host="IT-WS-02"),
        ]
    )

    found = events.search_events(
        "hr-laptop-02",
        START,
        START + timedelta(minutes=10),
        EventKind.PROCESS,
    )

    assert [event.id for event in found.events] == [
        "evt-HR-LAPTOP-02-0-1",
        "evt-HR-LAPTOP-02-5-1",
        "evt-HR-LAPTOP-02-10-1",
    ]


def test_empty_search_says_so():
    found = Events([_event(0)]).search_events(
        "HR-LAPTOP-02", START + timedelta(minutes=1), START + timedelta(minutes=2)
    )

    assert found.events == []
    assert found.note.value.startswith("no events found on HR-LAPTOP-02")
    assert found.note.source == Source.TRUSTED


def test_one_event_is_not_plural():
    found = Events([_event(0)]).search_events("HR-LAPTOP-02", START, START)

    assert found.note.value.startswith("1 event on HR-LAPTOP-02")


def test_long_search_keeps_the_middle_and_says_how_many():
    events = Events([_event(minute) for minute in range(MAX_EVENTS + 1)])

    # the middle is minute 30, so minute 0 is the one left out
    found = events.search_events("HR-LAPTOP-02", START, START + timedelta(hours=1))

    assert [event.time for event in found.events] == [
        START + timedelta(minutes=minute) for minute in range(1, MAX_EVENTS + 1)
    ]
    assert f"the {MAX_EVENTS} of {MAX_EVENTS + 1} events" in found.note.value


@pytest.mark.parametrize(
    ("event", "kind", "summary"),
    [
        (
            _event(
                0,
                ParentImage="cmd.exe",
                Image="whoami.exe",
                ProcessId="4",
                User="nkaur",
                CommandLine="whoami /user",
            ),
            EventKind.PROCESS,
            "cmd.exe started whoami.exe (pid 4) as nkaur: whoami /user",
        ),
        (
            _event(0, Image="cmd.exe", User="nkaur", CommandLine="whoami"),
            EventKind.PROCESS,
            "? started cmd.exe (pid ?) as nkaur: whoami",
        ),
        (
            _event(0, event_id=11, Image="cmd.exe", TargetFileName="C:\\a.txt"),
            EventKind.FILE,
            "cmd.exe created C:\\a.txt",
        ),
        (
            _event(0, event_id=99),
            EventKind.OTHER,
            f"event 99 in {SYSMON}",
        ),
    ],
    ids=["quotes the event", "missing field", "other spelling", "unknown type"],
)
def test_summary_is_one_line_marked_attacker_written(event, kind, summary):
    found = Events([event]).search_events("HR-LAPTOP-02", START, START)

    assert found.events[0].kind == kind
    assert found.events[0].summary.value == summary
    assert found.events[0].summary.source == Source.ATTACKER_CAN_WRITE


def test_long_summary_is_cut():
    event = _event(0, event_id=4104, Channel="PowerShell", ScriptBlockText="x" * 500)

    found = Events([event]).search_events("HR-LAPTOP-02", START, START)

    assert len(found.events[0].summary.value) == 200
    assert found.events[0].summary.value.endswith("…")
