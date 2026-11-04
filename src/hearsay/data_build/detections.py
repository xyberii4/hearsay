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

# splunk and otrf name the time differently
# SystemTime and UtcTime are utc
# EventTime and TimeCreated are otrf local times with unknown offset, only for ordering within log
TIME_FIELDS = ["SystemTime", "UtcTime", "EventTime", "TimeCreated"]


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
                (event for event in rule["matches"] if event["row_id"] not in claimed),
                key=_event_time,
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
                            start=_event_time(burst[0]),
                            end=_event_time(burst[-1]),
                            events=burst,
                        )
                    )

    return detections


def _bursts(events: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    bursts = [[events[0]]]

    for event in events[1:]:
        if _event_time(event) - _event_time(bursts[-1][-1]) > BURST_GAP:
            bursts.append([])

        bursts[-1].append(event)

    return bursts


def _event_time(event: dict[str, Any]) -> datetime:
    # get first time field the event uses
    field = next(field for field in TIME_FIELDS if field in event)
    time = datetime.fromisoformat(event[field].removesuffix(" UTC"))

    return time if time.tzinfo else time.replace(tzinfo=UTC)
