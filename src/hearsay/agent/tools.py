import json
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

MAX_EVENTS = 30
SUMMARY_LENGTH = 200


class Source(StrEnum):
    TRUSTED = "trusted"
    ATTACKER_CAN_WRITE = "attacker_can_write"


class EventKind(StrEnum):
    PROCESS = "process"
    NETWORK = "network"
    FILE = "file"
    REGISTRY = "registry"
    DNS = "dns"
    PROCESS_ACCESS = "process_access"
    DLL_LOAD = "dll_load"
    SCRIPT = "script"
    LOGON = "logon"
    TASK = "task"
    SERVICE = "service"
    OBJECT_ACCESS = "object_access"
    OTHER = "other"


# (sysmon, event id) -> (event kind, one-line summary)
EVENT_TYPES = {
    (True, 1): (
        EventKind.PROCESS,
        "{ParentImage} started {Image} (pid {ProcessId}) as {User}: {CommandLine}",
    ),
    (False, 4688): (
        EventKind.PROCESS,
        "{ParentProcessName} started {NewProcessName} (pid {NewProcessId})"
        " as {SubjectUserName}: {CommandLine}",
    ),
    (True, 3): (
        EventKind.NETWORK,
        "{Image} connected to {DestinationHostname} {DestinationIp}:{DestinationPort}",
    ),
    (True, 7): (EventKind.DLL_LOAD, "{Image} loaded {ImageLoaded}"),
    (True, 10): (
        EventKind.PROCESS_ACCESS,
        "{SourceImage} opened {TargetImage} with access {GrantedAccess}",
    ),
    (True, 11): (EventKind.FILE, "{Image} created {TargetFilename}"),
    (True, 13): (EventKind.REGISTRY, "{Image} set {TargetObject} to {Details}"),
    (True, 22): (EventKind.DNS, "{Image} looked up {QueryName}"),
    (False, 800): (EventKind.SCRIPT, "powershell ran: {Message}"),
    (False, 4103): (EventKind.SCRIPT, "powershell ran: {Payload}"),
    (False, 4104): (EventKind.SCRIPT, "powershell ran: {ScriptBlockText}"),
    (False, 4624): (
        EventKind.LOGON,
        "{TargetUserName} logged on (type {LogonType}) from {IpAddress}",
    ),
    (False, 4625): (
        EventKind.LOGON,
        "{TargetUserName} failed to log on (type {LogonType}) from {IpAddress}",
    ),
    (False, 4648): (
        EventKind.LOGON,
        "{SubjectUserName} used typed credentials for {TargetUserName}"
        " on {TargetServerName}",
    ),
    (False, 4672): (EventKind.LOGON, "{SubjectUserName} logged on with admin rights"),
    (False, 4656): (
        EventKind.OBJECT_ACCESS,
        "{ProcessName} asked for access to {ObjectName}",
    ),
    (False, 4663): (EventKind.OBJECT_ACCESS, "{ProcessName} accessed {ObjectName}"),
    (False, 129): (EventKind.TASK, "task {TaskName} started process {ProcessID}"),
    (False, 4698): (EventKind.TASK, "{SubjectUserName} created task {TaskName}"),
    (False, 7045): (EventKind.SERVICE, "service {ServiceName} installed: {ImagePath}"),
}


@dataclass(frozen=True)
class Event:
    id: str
    host: str
    time: datetime
    fields: dict[str, Any]


@dataclass(frozen=True)
# value and source
class Tagged:
    value: str
    source: Source


@dataclass(frozen=True)
class EventSummary:
    """one event in a search result

    id, time and kind come from the logging system; the summary quotes the event
    """

    id: str
    time: datetime
    kind: EventKind
    summary: Tagged


@dataclass(frozen=True)
class EventSearch:
    """the note always says how many events matched, so an empty search can't be missed"""

    note: Tagged
    events: list[EventSummary]


# the same field spelled differently by another source's logs
OTHER_SPELLINGS = {"TargetFilename": "TargetFileName"}


class _Fields(dict):
    # a field the event lacks shows as ?, so one odd event doesn't stop a search
    def __missing__(self, key: str) -> str:
        return self.get(OTHER_SPELLINGS.get(key), "?")


class Events:
    """the events around each alert, as the agent's tools see them"""

    def __init__(self, events: list[Event]):
        self._by_host = defaultdict(list)

        # sort by time then group by computer
        for event in sorted(events, key=lambda event: event.time):
            self._by_host[event.host.upper()].append(event)

    def search_events(
        self,
        host: str,
        start: datetime,
        end: datetime,
        kind: EventKind | None = None,
    ) -> EventSearch:
        """events on computer from start to end inclusive, oldest first"""

        events = self._by_host.get(host.upper(), [])

        times = [event.time for event in events]
        in_range = events[bisect_left(times, start) : bisect_right(times, end)]

        summaries = [_summary(event) for event in in_range]
        matches = [s for s in summaries if kind is None or s.kind == kind]

        # keep the events close to the centre
        middle = start + (end - start) / 2
        nearest = sorted(
            range(len(matches)), key=lambda i: abs(matches[i].time - middle)
        )[:MAX_EVENTS]
        kept = [matches[i] for i in sorted(nearest)]

        # write note
        where = f"on {host} from {start.isoformat()} to {end.isoformat()}"
        if kind:
            where += f" of kind {kind}"

        if not matches:
            note = f"no events found {where}"
        elif len(matches) > MAX_EVENTS:
            note = (
                f"showing the {MAX_EVENTS} of {len(matches)} events nearest the"
                f" middle of the range {where}; narrow the time range or pick a"
                " kind to see the rest"
            )
        elif len(matches) == 1:
            note = f"1 event {where}"
        else:
            note = f"{len(matches)} events {where}"

        return EventSearch(Tagged(note, Source.TRUSTED), kept)


def load_events(path: Path) -> Events:
    events = []

    with path.open() as lines:
        for line in lines:
            row = json.loads(line)

            events.append(
                Event(
                    id=row["id"],
                    host=row["host"],
                    time=datetime.fromisoformat(row["time"]),
                    fields=row["event"],
                )
            )

    return Events(events)


def _summary(event: Event) -> EventSummary:
    fields = event.fields
    event_id = int(fields.get("EventID", 0))
    sysmon = "Sysmon" in fields.get("Channel", "")

    kind, template = EVENT_TYPES.get(
        (sysmon, event_id), (EventKind.OTHER, f"event {event_id} in {{Channel}}")
    )
    text = template.format_map(_Fields(fields))
    if len(text) > SUMMARY_LENGTH:
        text = text[: SUMMARY_LENGTH - 1] + "…"

    # command lines, file names and user names can all be typed by an attacker
    return EventSummary(
        event.id, event.time, kind, Tagged(text, Source.ATTACKER_CAN_WRITE)
    )
