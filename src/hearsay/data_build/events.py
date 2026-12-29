"""the events the agent's tools search, saved with stable ids"""

import hashlib
import json
from collections import defaultdict
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

from hearsay.data_build.detections import Detection, convert_to_utc, event_time

WINDOW = timedelta(minutes=30)

# event types read around an alert
# some like sysmon's dll loads, are mostly noise
SYSMON_TYPES = {
    1,  # process started
    3,  # network connection
    11,  # file created
    13,  # registry value set
    22,  # dns lookup
}
WINDOWS_TYPES = {
    4104,  # powershell script text
    4624,  # logon
    4625,  # failed logon
    4648,  # logon with typed credentials
    4672,  # admin logon
    4688,  # process started
    4698,  # scheduled task created
    7045,  # service installed
}
SYSMON_PROCESS_ACCESS = 10

EVENTS_SUFFIX = ".events.jsonl"


def surroundings(detections: list[Detection], hits: Path) -> list[Detection]:
    """the events around alerts, one group per recording, computer and lab day

    one group per lab day, so rename, scrub and move see each event once
    """

    groups = defaultdict(list)
    for detection in detections:
        groups[detection.log.parent, detection.host, detection.start.date()].append(
            detection
        )

    own = {(d.log, event["row_id"]) for d in detections for event in d.events}
    found = defaultdict(list)

    for recording in sorted({key[0] for key in groups}):
        keys = [key for key in groups if key[0] == recording]

        # every log in the folder, as splunk keeps each log type in its own file
        for path in sorted((hits / recording).glob(f"*{EVENTS_SUFFIX}")):
            log = recording / (path.name.removesuffix(EVENTS_SUFFIX) + ".json")

            # line by line, as one log can be hundreds of megabytes
            with path.open() as lines:
                for row_id, line in enumerate(lines, start=1):
                    event = convert_to_utc(json.loads(line), recording)

                    if (log, row_id) not in own and not _useful(event):
                        continue

                    host = event.get("Computer") or event.get("Hostname")
                    key = next(
                        (
                            key
                            for key in keys
                            if key[1] == host and _near(event, groups[key])
                        ),
                        None,
                    )

                    if key:
                        found[key].append({"id": event_id(log, row_id), **event})

    return [
        replace(
            members[0],
            start=min(d.start for d in members),
            end=max(d.end for d in members),
            events=sorted(found[key], key=event_time),
        )
        for key, members in groups.items()
    ]


def event_id(log: Path, row_id: int) -> str:
    return "evt-" + hashlib.sha256(f"{log}:{row_id}".encode()).hexdigest()[:10]


def save_events(windows: list[Detection], path: Path):
    """write every event as json lines in time order"""

    rows = sorted(
        (
            (event_time(event), event["id"], window.host, event)
            for window in windows
            for event in window.events
        ),
        key=lambda row: row[:2],
    )

    if len({row[1] for row in rows}) != len(rows):
        raise ValueError("two events got the same id; make event ids longer")

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w") as out:
        for time, id_, host, event in rows:
            row = {
                "id": id_,
                "host": host,
                "time": time.isoformat().replace("+00:00", "Z"),
                "event": {k: v for k, v in event.items() if k != "id"},
            }
            out.write(json.dumps(row) + "\n")


def _useful(event: dict[str, Any]) -> bool:
    kind = int(event.get("EventID", 0))

    if "Sysmon" not in event.get("Channel", ""):
        return kind in WINDOWS_TYPES

    # lsass is how passwords are stolen; other process opens are noise
    if kind == SYSMON_PROCESS_ACCESS:
        return str(event.get("TargetImage", "")).lower().endswith("\\lsass.exe")

    return kind in SYSMON_TYPES


def _near(event: dict[str, Any], alerts: list[Detection]) -> bool:
    time = event_time(event)

    return any(a.start - WINDOW <= time <= a.end + WINDOW for a in alerts)
