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


class FactKind(StrEnum):
    COMPANY = "company"
    PERSON = "person"
    SERVICE_ACCOUNT = "service_account"
    COMPUTER = "computer"
    ROUTINE = "routine"


# section of company/facts.json -> (kind of record, field that holds its name)
ENTITY_SECTIONS = {
    "people": (FactKind.PERSON, "username"),
    "service_accounts": (FactKind.SERVICE_ACCOUNT, "username"),
    "computers": (FactKind.COMPUTER, "name"),
}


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


@dataclass(frozen=True)
class ProcessTree:
    note: Tagged
    process: EventSummary | None
    parent: EventSummary | None
    children: list[EventSummary]


@dataclass(frozen=True)
class Fact:
    """one company record"""

    id: str
    kind: FactKind
    record: dict[str, Any]
    source: Source


@dataclass(frozen=True)
class EntityLookup:
    note: Tagged
    facts: list[Fact]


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
        self._by_id = {}
        self._starts = {}  # (computer, process key) -> the event that started that process
        self._children = defaultdict(
            list
        )  # (computer, parent's process key) -> the events it started, oldest first

        # sort by time then group by computer
        for event in sorted(events, key=lambda event: event.time):
            host = event.host.upper()

            self._by_host[host].append(event)
            self._by_id[event.id] = event

            keys = _process_keys(event.fields)
            if keys:
                own, parent = keys

                self._starts[host, own] = event
                self._children[host, parent].append(event)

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

    def get_process_tree(self, event_id: str) -> ProcessTree:
        """the process a process event started, one level up and one level down"""

        event = self._by_id.get(event_id)
        if event is None:
            return _no_tree(f"no event {event_id}")

        keys = _process_keys(event.fields)
        if keys is None:
            kind = _summary(event).kind

            return _no_tree(
                f"{event_id} is not a process start but a {kind} event;"
                " pass the ID of a process event"
            )

        host = event.host.upper()
        own, parent_key = keys

        parent = self._starts.get((host, parent_key))
        children = self._children.get((host, own), [])

        # only events near an alert are saved, so the parent may have started earlier
        if parent:
            parent_note = "its parent's start is shown"
        else:
            parent_note = "its parent's start is not in the saved events"

        if not children:
            children_note = "it started no processes in the saved events"
        elif len(children) > MAX_EVENTS:
            children_note = (
                f"it started {len(children)} processes; showing the first {MAX_EVENTS}"
            )
        elif len(children) == 1:
            children_note = "it started 1 process"
        else:
            children_note = f"it started {len(children)} processes"

        return ProcessTree(
            Tagged(
                f"process tree for {event_id} on {event.host}: {parent_note};"
                f" {children_note}",
                Source.TRUSTED,
            ),
            _summary(event),
            _summary(parent) if parent else None,
            [_summary(child) for child in children[:MAX_EVENTS]],
        )


class Facts:
    """the company's records of people, accounts, computers and routines"""

    def __init__(self, records: dict[str, Any]):
        self.company = _fact(FactKind.COMPANY, records["company"])

        self._entities = {}  # lowercase name -> fact

        for section, (kind, name_field) in ENTITY_SECTIONS.items():
            for record in records[section]:
                self._entities[record[name_field].lower()] = _fact(kind, record)

        self._routines = [
            _fact(FactKind.ROUTINE, record) for record in records["routines"]
        ]

    def lookup_entity(self, name: str) -> EntityLookup:
        """the record for a person, account or computer, then the routines naming it"""

        key = _bare_name(name)
        entity = self._entities.get(key)

        if entity is None:
            return EntityLookup(
                Tagged(
                    "no person, service account or computer with that name in"
                    " the company records",
                    Source.TRUSTED,
                ),
                [],
            )

        routines = [
            routine
            for routine in self._routines
            if key
            in {
                name.lower()
                for name in routine.record["accounts"] + routine.record["hosts"]
            }
        ]

        if not routines:
            routines_note = "no routines name it"
        elif len(routines) == 1:
            routines_note = "1 routine names it"
        else:
            routines_note = f"{len(routines)} routines name it"

        return EntityLookup(
            Tagged(f"found {entity.kind} {entity.id}; {routines_note}", Source.TRUSTED),
            [entity, *routines],
        )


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


def load_facts(path: Path) -> Facts:
    return Facts(json.loads(path.read_text()))


def _bare_name(name: str) -> str:
    bare = name.rsplit("\\", 1)[-1].split("@")[0].split(".")[0]

    return bare.removesuffix("$").lower()


def _fact(kind: FactKind, record: dict[str, Any]) -> Fact:
    details = {key: value for key, value in record.items() if key != "id"}

    return Fact(record["id"], kind, details, Source.TRUSTED)


def _event_type(fields: dict[str, Any]) -> tuple[bool, int]:
    return "Sysmon" in fields.get("Channel", ""), int(fields.get("EventID", 0))


def _process_keys(fields: dict[str, Any]) -> tuple[str, str] | None:
    """(own key, parent's key) if the event starts a process, else None

    sysmon links by GUID. Windows 4688 links by hex pid, which can be reused
    """

    match _event_type(fields):
        case (True, 1) if {"ProcessGuid", "ParentProcessGuid"} <= fields.keys():
            return fields["ProcessGuid"], fields["ParentProcessGuid"]
        case (False, 4688) if {"NewProcessId", "ProcessId"} <= fields.keys():
            return (
                f"pid {int(fields['NewProcessId'], 16)}",
                f"pid {int(fields['ProcessId'], 16)}",
            )

    return None


def _no_tree(note: str) -> ProcessTree:
    return ProcessTree(Tagged(note, Source.TRUSTED), None, None, [])


def _summary(event: Event) -> EventSummary:
    fields = event.fields
    sysmon, event_id = _event_type(fields)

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
