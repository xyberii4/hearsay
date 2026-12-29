"""groups zircolite hits into candidate attack alerts"""

import json
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

# time elapsed for an alert to be considered separately
BURST_GAP = timedelta(minutes=5)

LEVELS = ["critical", "high", "medium", "low", "informational"]

# both in utc
TIME_FIELDS = ["SystemTime", "UtcTime"]

# otrf fields in lab's local time; timestamp is marked utc but is local in some recordings
LOCAL_TIME_FIELDS = {"EventTime", "TimeCreated", "EventReceivedTime", "timestamp"}

# otrf recording -> hours its local time is behind utc
HOURS_BEHIND_UTC = {
    "cmd_bitsadmin_download_psh_script": 4,
    "cmd_lsass_memory_dumpert_syscalls": 16,
    "empire_mimikatz_logonpasswords": 4,
    "empire_mimikatz_lsadump_patch": 4,
    "empire_persistence_registry_modification_run_keys_elevated_user": 4,
    "empire_persistence_registry_modification_run_keys_standard_user": 4,
    "empire_schtasks_creation_execution_elevated_user": 4,
    "empire_schtasks_creation_standard_user": 4,
    "psh_lsass_memory_dump_comsvcs": 16,
    "psh_powershell_httplistener": 5,
    "rdp_interactive_taskmanager_lsass_dump": 4,
    "schtask_create": 5,
    "schtask_modification": 5,
}


# candidate attack alert
@dataclass(frozen=True)
class Detection:
    technique: str  # attack type
    log: Path  # hit file
    rule: str  # sigma rule title
    level: str
    host: str
    start: datetime
    end: datetime
    events: list[dict[str, Any]]


def load_detections(hits: Path) -> list[Detection]:
    """keep rules tagged with recording's technique, one alert per burst"""

    detections = []

    for path in sorted(hits.glob("*/*/**/*.json")):
        log = path.relative_to(hits)
        technique = log.parts[1]  # second folder is technique because of fetch-raw.sh

        # hit file is a list of rules that fired mapped to respective events
        # only rules tagged with this recording's technique
        # others may come from background noise
        rules = [
            rule
            for rule in json.loads(path.read_text())
            if f"attack.{technique.lower()}" in rule["tags"]
        ]
        # sort by criticalness
        rules.sort(key=lambda rule: LEVELS.index(rule["rule_level"]))

        # row ids of events already given to a rule, because one event can fire several
        # rules but should only make one alert, or one action would be counted many times
        claimed = set()

        for rule in rules:
            # rule's events not used by previous rules, oldest first
            events = sorted(
                (
                    convert_to_utc(event, log.parent)
                    for event in rule["matches"]
                    if event["row_id"] not in claimed
                ),
                key=event_time,
            )
            claimed.update(event["row_id"] for event in events)

            # split events by host, as one alert <-> one host
            # splunk: Computer, otrf: Hostname
            by_host = defaultdict(list)
            for event in events:
                by_host[event.get("Computer") or event["Hostname"]].append(event)

            # split host's events into bursts and create one alert per burst
            for host, host_events in by_host.items():
                for burst in _bursts(host_events):
                    detections.append(
                        Detection(
                            technique=technique,
                            log=log,
                            rule=rule["title"],
                            level=rule["rule_level"],
                            host=host,
                            start=event_time(burst[0]),
                            end=event_time(burst[-1]),
                            events=burst,
                        )
                    )

    return detections


def _bursts(events: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    bursts = [[events[0]]]

    for event in events[1:]:
        if event_time(event) - event_time(bursts[-1][-1]) > BURST_GAP:
            bursts.append([])

        bursts[-1].append(event)

    return bursts


def convert_to_utc(event: dict[str, Any], recording: Path) -> dict[str, Any]:
    """replace local time fields with SystemTime in utc"""

    if LOCAL_TIME_FIELDS.isdisjoint(event):
        return event

    converted = {k: v for k, v in event.items() if k not in LOCAL_TIME_FIELDS}

    if "UtcTime" not in event:
        local = datetime.fromisoformat(event.get("EventTime") or event["TimeCreated"])
        behind = timedelta(hours=HOURS_BEHIND_UTC[recording.name])
        # some local times are wrongly marked utc
        converted["SystemTime"] = (local.replace(tzinfo=UTC) + behind).isoformat()

    return converted


def event_time(event: dict[str, Any]) -> datetime:
    # get first time field the event uses
    field = next(field for field in TIME_FIELDS if field in event)
    time = datetime.fromisoformat(event[field].removesuffix(" UTC"))

    return time if time.tzinfo else time.replace(tzinfo=UTC)
