from datetime import UTC, datetime, time, timedelta
from pathlib import Path

import pytest

from hearsay.data_build.detections import Detection
from hearsay.data_build.timeline import (
    FIRST_DAY,
    LAST_DAY,
    Routine,
    company_days,
    move,
)

LAB = datetime(2020, 12, 9, 8, 46, 11, 351819, tzinfo=UTC)

MORNINGS = Routine(["Mon", "Tue", "Wed", "Thu", "Fri"], time(7, 0), time(10, 0))


def _detection(start: datetime, recording: str = "encoded_powershell") -> Detection:
    return Detection(
        technique="T1059.001",
        log=Path("splunk/T1059.001") / recording / "windows-sysmon.json",
        rule="Rule",
        level="high",
        host="SRV-DC-01",
        start=start,
        end=start,
        events=[
            {
                "SystemTime": f"{start:%Y-%m-%dT%H:%M:%S}.351819900Z",
                "Message": f"UtcTime: {start:%Y-%m-%d %H:%M:%S}.351",
                "EventID": 1,
            }
        ],
    )


def _move_all(alerts: list[tuple[Detection, Routine | None]]) -> list[Detection]:
    shifts = company_days(alerts)
    return [move(detection, shifts) for detection, _ in alerts]


def test_moves_a_lab_day_by_whole_days_into_the_month():
    first, later = _move_all(
        [(_detection(LAB), None), (_detection(LAB + timedelta(minutes=7)), None)]
    )

    assert FIRST_DAY <= first.start.date() <= LAST_DAY
    assert first.start.time() == LAB.time()
    assert later.start - first.start == timedelta(minutes=7)
    assert first.events[0] == {
        "SystemTime": f"{first.start:%Y-%m-%dT%H:%M:%S}.351819900Z",
        "Message": f"UtcTime: {first.start:%Y-%m-%d %H:%M:%S}.351",
        "EventID": 1,
    }


def test_puts_routine_alerts_on_days_their_routine_allows():
    # several recordings, so several random draws
    alerts = [(_detection(LAB, recording), MORNINGS) for recording in "abcde"]

    assert all(MORNINGS.allows(d.start) for d in _move_all(alerts))


def test_stops_when_no_day_fits_the_routine():
    never = Routine([], time(0, 0), time(23, 59))

    with pytest.raises(ValueError, match="no day in the company's month fits"):
        company_days([(_detection(LAB), never)])
