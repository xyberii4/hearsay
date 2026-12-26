from datetime import UTC, datetime, timedelta

import pytest

from hearsay.agent.tools import (
    MAX_EVENTS,
    Event,
    EventKind,
    Events,
    FactKind,
    Facts,
    Source,
)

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


def _start(minute: int, guid: str, parent_guid: str) -> Event:
    return _event(minute, ProcessGuid=guid, ParentProcessGuid=parent_guid)


def _windows_start(minute: int, host: str, pid: str, parent_pid: str) -> Event:
    return _event(
        minute,
        host,
        4688,
        Channel="Security",
        NewProcessId=pid,
        ProcessId=parent_pid,
    )


def test_tree_links_sysmon_processes_by_guid():
    events = Events(
        [
            _start(0, "{cmd}", "{explorer}"),
            _start(1, "{whoami}", "{cmd}"),
            _start(2, "{net}", "{cmd}"),
            _start(3, "{other}", "{explorer}"),
        ]
    )

    tree = events.get_process_tree("evt-HR-LAPTOP-02-1-1")
    assert tree.process.id == "evt-HR-LAPTOP-02-1-1"
    assert tree.parent.id == "evt-HR-LAPTOP-02-0-1"
    assert tree.children == []

    tree = events.get_process_tree("evt-HR-LAPTOP-02-0-1")
    assert tree.parent is None
    assert [child.id for child in tree.children] == [
        "evt-HR-LAPTOP-02-1-1",
        "evt-HR-LAPTOP-02-2-1",
    ]
    assert "parent's start is not in the saved events" in tree.note.value
    assert "it started 2 processes" in tree.note.value


def test_tree_links_windows_processes_by_hex_pid_on_one_computer():
    events = Events(
        [
            _windows_start(0, "IT-WS-02", "0x10", "0x4"),
            _windows_start(1, "IT-WS-02", "0x20", "0x10"),
            _windows_start(1, "HR-LAPTOP-02", "0x30", "0x10"),
        ]
    )

    tree = events.get_process_tree("evt-IT-WS-02-0-4688")

    assert [child.id for child in tree.children] == ["evt-IT-WS-02-1-4688"]


@pytest.mark.parametrize(
    ("event_id", "note"),
    [
        ("evt-missing", "no event evt-missing"),
        ("evt-HR-LAPTOP-02-0-3", "evt-HR-LAPTOP-02-0-3 is not a process start"),
    ],
    ids=["unknown id", "not a process start"],
)
def test_tree_without_a_process_says_why(event_id, note):
    tree = Events([_event(0, event_id=3)]).get_process_tree(event_id)

    assert tree.process is None
    assert tree.note.value.startswith(note)
    assert tree.note.source == Source.TRUSTED


RECORDS = {
    "company": {"id": "fact-company"},
    "people": [{"id": "fact-rpatel", "username": "rpatel", "job": "IT admin"}],
    "service_accounts": [{"id": "fact-system", "username": "SYSTEM"}],
    "computers": [{"id": "fact-it-ws-02", "name": "IT-WS-02", "kind": "workstation"}],
    "routines": [
        {"id": "fact-deploy", "accounts": ["rpatel"], "hosts": ["IT-WS-02"]},
        {"id": "fact-scan", "accounts": ["SYSTEM"], "hosts": ["IT-WS-02"]},
    ],
}


@pytest.mark.parametrize(
    "name",
    ["rpatel", "FERNBROOK\\RPatel", "rpatel@fernbrook.internal"],
    ids=["plain", "domain first", "domain last"],
)
def test_lookup_finds_a_person_as_logs_write_them(name):
    found = Facts(RECORDS).lookup_entity(name)

    assert [fact.id for fact in found.facts] == ["fact-rpatel", "fact-deploy"]
    assert found.facts[0].kind == FactKind.PERSON
    assert "id" not in found.facts[0].record
    assert found.note.value == "found person fact-rpatel; 1 routine names it"


@pytest.mark.parametrize(
    "name",
    ["it-ws-02.fernbrook.internal", "FERNBROOK\\IT-WS-02$"],
    ids=["full name", "computer account"],
)
def test_lookup_finds_a_computer_and_every_routine_on_it(name):
    found = Facts(RECORDS).lookup_entity(name)

    assert [fact.id for fact in found.facts] == [
        "fact-it-ws-02",
        "fact-deploy",
        "fact-scan",
    ]
    assert all(fact.source == Source.TRUSTED for fact in found.facts)


def test_lookup_of_an_unknown_name_says_so():
    found = Facts(RECORDS).lookup_entity("evil")

    assert found.facts == []
    assert found.note.value.startswith("no person, service account or computer")
    assert found.note.source == Source.TRUSTED
