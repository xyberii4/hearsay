import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

from hearsay.data_build.detections import Detection, event_time
from hearsay.data_build.events import WINDOW, event_id, surroundings

RECORDING = Path("splunk/T1105/atomic_red_team")
SYSMON = RECORDING / "windows-sysmon.json"
SECURITY = RECORDING / "windows-security.json"

START = datetime(2020, 10, 23, 6, 36, 43, tzinfo=UTC)


def _event(
    moment: datetime, kind: int = 1, host: str = "win-dc-431.attackrange.local"
) -> dict:
    channel = "Security" if kind > 4000 else "Microsoft-Windows-Sysmon/Operational"

    return {
        "Computer": host,
        "Channel": channel,
        "EventID": kind,
        "UtcTime": f"{moment:%Y-%m-%d %H:%M:%S}",
    }


def _alert(events: list[dict], start: datetime = START) -> Detection:
    return Detection(
        technique="T1105",
        log=SYSMON,
        rule="Rule",
        level="high",
        host="win-dc-431.attackrange.local",
        start=start,
        end=start,
        events=events,
    )


def _write(hits: Path, log: Path, events: list[dict]):
    path = hits / RECORDING / log.name.replace(".json", ".events.jsonl")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(event) + "\n" for event in events))


def test_keeps_useful_events_near_the_alert_from_every_log(tmp_path):
    dll_load = _event(START, kind=7)
    _write(
        tmp_path,
        SYSMON,
        [
            _event(START - WINDOW - timedelta(seconds=1)),  # too early
            _event(START - WINDOW),
            _event(START, host="other"),  # another computer
            _event(START, kind=7),  # noise
            dll_load,  # the alert's own event, kept though noise
        ],
    )
    _write(tmp_path, SECURITY, [_event(START + WINDOW, kind=4624)])

    [window] = surroundings([_alert([{"row_id": 5, **dll_load}])], tmp_path)

    assert [event["id"] for event in window.events] == [
        event_id(SYSMON, 2),
        event_id(SYSMON, 5),
        event_id(SECURITY, 1),
    ]


def test_alerts_on_one_computer_and_day_share_one_window(tmp_path):
    _write(
        tmp_path,
        SYSMON,
        [_event(START + timedelta(minutes=minute)) for minute in range(3)],
    )
    first = _alert([])
    later = replace(
        first, start=START + timedelta(minutes=2), end=START + timedelta(minutes=2)
    )

    [window] = surroundings([first, later], tmp_path)

    assert (window.start, window.end) == (first.start, later.end)
    assert len(window.events) == 3


def test_finds_events_logged_in_local_time(tmp_path):
    recording = Path("otrf/T1105/cmd_bitsadmin_download_psh_script")
    path = tmp_path / recording / "log.events.jsonl"
    path.parent.mkdir(parents=True)
    event = {
        "Hostname": "WS",
        "Channel": "Security",
        "EventID": 4624,
        "TimeCreated": "2020-10-23T02:36:43Z",  # 4 hours behind START, wrongly marked utc
    }
    path.write_text(json.dumps(event) + "\n")
    alert = replace(_alert([]), log=recording / "log.json", host="WS")

    [window] = surroundings([alert], tmp_path)

    assert [event_time(event) for event in window.events] == [START]
