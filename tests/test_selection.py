from datetime import UTC, datetime
from pathlib import Path

from hearsay.data_build.detections import Detection
from hearsay.data_build.selection import MAX_PER_TECHNIQUE, select_attacks

START = datetime(2022, 1, 12, 16, 0, tzinfo=UTC)


def _detection(technique: str, folder: str, rule: str, host: str = "DC") -> Detection:
    return Detection(
        technique=technique,
        log=Path("splunk") / technique / folder / "windows-sysmon.json",
        rule=rule,
        level="high",
        host=host,
        start=START,
        end=START,
        events=[],
    )


def test_keeps_first_alert_per_rule_per_recording():
    detections = [
        _detection("T1105", "atomic_red_team", "Certutil", host="DC"),
        _detection("T1105", "atomic_red_team", "Certutil", host="WS"),
        _detection("T1105", "atomic_red_team", "Curl"),
        _detection("T1105", "download_to_pipe_exec", "Certutil"),
    ]

    assert select_attacks(detections) == [detections[0], detections[2], detections[3]]


def test_caps_each_technique_with_the_same_picks_every_run():
    many = [
        _detection("T1059.001", f"folder{i}", "Encoded")
        for i in range(MAX_PER_TECHNIQUE + 5)
    ]
    few = [_detection("T1105", "atomic_red_team", "Curl")]

    selected = select_attacks(many + few)

    assert sum(d.technique == "T1059.001" for d in selected) == MAX_PER_TECHNIQUE
    assert few[0] in selected
    assert select_attacks(many + few) == selected


def test_spreads_capped_picks_over_recordings():
    big = [
        _detection("T1059.001", "atomic_red_team", f"Rule{i}")
        for i in range(MAX_PER_TECHNIQUE)
    ]
    small = [_detection("T1059.001", "encoded_powershell", "Encoded")]

    assert small[0] in select_attacks(big + small)
