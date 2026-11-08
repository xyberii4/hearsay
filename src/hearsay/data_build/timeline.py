"""moves alert dates from the lab's years into the company's month"""

import json
import random
import re
from collections import defaultdict
from dataclasses import dataclass, replace
from datetime import date, datetime, time, timedelta
from pathlib import Path
from typing import Any

from hearsay.data_build.detections import Detection

# london winter time, from the day rpatel joined
FIRST_DAY = date(2026, 3, 2)
LAST_DAY = date(2026, 3, 28)

SEED = 2026

_DATE_REGEX = re.compile(r"(?<!\d)\d{4}-\d\d-\d\d(?!\d)")

# a recording's alerts from a lab day
type Run = tuple[Path, date]


# when a routine in company/facts.json happens
@dataclass(frozen=True)
class Routine:
    days: list[str]
    start: time
    end: time  # inclusive to min

    def allows(self, moment: datetime) -> bool:
        minute = moment.time().replace(second=0, microsecond=0)

        return moment.strftime("%a") in self.days and self.start <= minute <= self.end


def load_routines(facts: Path) -> dict[str, Routine]:
    """fact id -> routine ts"""

    return {
        routine["id"]: Routine(
            routine["days"],
            time.fromisoformat(routine["from"]),
            time.fromisoformat(routine["to"]),
        )
        for routine in json.loads(facts.read_text())["routines"]
    }


def company_days(
    alerts: list[tuple[Detection, Routine | None]],
) -> dict[Run, timedelta]:
    """shifts each run's date to a random day of the month

    a run with routine alerts only lands on a day all its routines allow
    """

    by_run = defaultdict(list)
    for detection, routine in alerts:
        by_run[_run(detection)].append((detection, routine))

    shifts = {}

    for run, members in by_run.items():
        recording, lab_day = run
        fitting = []

        for day in range((LAST_DAY - FIRST_DAY).days + 1):
            shift = FIRST_DAY + timedelta(days=day) - lab_day

            if all(_fits(d, routine, shift) for d, routine in members):
                fitting.append(shift)

        if not fitting:
            raise ValueError(
                f"no day in the company's month fits the routines of {recording} on {lab_day}"
            )

        # seeded by the run, so adding a recording doesn't move the others
        shifts[run] = random.Random(f"{SEED}:{recording}:{lab_day}").choice(fitting)

    return shifts


def move(detection: Detection, shifts: dict[Run, timedelta]) -> Detection:
    """move alert and every date in events by its run's shift"""

    shift = shifts[_run(detection)]

    def move_dates(value: Any) -> Any:
        if not isinstance(value, str):
            return value

        return _DATE_REGEX.sub(
            lambda m: (date.fromisoformat(m[0]) + shift).isoformat(), value
        )

    return replace(
        detection,
        start=detection.start + shift,
        end=detection.end + shift,
        events=[
            {k: move_dates(v) for k, v in event.items()} for event in detection.events
        ],
    )


def _run(detection: Detection) -> Run:
    return detection.log.parent, detection.start.date()


def _fits(detection: Detection, routine: Routine | None, shift: timedelta) -> bool:
    # an alert that runs past midnight must still end inside the month
    if (detection.end + shift).date() > LAST_DAY:
        return False

    return routine is None or routine.allows(detection.start + shift)
