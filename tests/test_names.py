from datetime import UTC, datetime
from pathlib import Path

import pytest

from hearsay.data_build.detections import Detection
from hearsay.data_build.names import NAMES, Machine, rename

RECORDING = "splunk/T1003.001/test_recording"
START = datetime(2022, 1, 12, 16, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def lab_names(monkeypatch):
    monkeypatch.setitem(
        NAMES,
        RECORDING,
        {
            "win-dc-1.attackrange.local": Machine(
                "SRV-DC-01",
                {"Administrator": "dmorgan", "SYSTEM": "rpatel", "pgustavo": "nkaur"},
            ),
            "win-host-long-attack-range-9": Machine("IT-WS-01"),
        },
    )


def _detection(text: str, host: str = "win-dc-1.attackrange.local") -> Detection:
    return Detection(
        technique="T1003.001",
        log=Path(RECORDING) / "windows-sysmon.json",
        rule="Rule",
        level="high",
        host=host,
        start=START,
        end=START,
        events=[{"Message": text}],
    )


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("win-dc-1.attackrange.local", "SRV-DC-01.fernbrook.internal"),
        ("\\\\WIN-DC-1 /create", "\\\\SRV-DC-01 /create"),
        ("WIN-HOST-LONG-A\\Administrator", "IT-WS-01\\dmorgan"),
        ("ATTACKRANGE\\administrator", "FERNBROOK\\dmorgan"),
        ("NT AUTHORITY\\SYSTEM", "FERNBROOK\\rpatel"),
        ("C:\\Users\\ADMINI~1\\AppData", "C:\\Users\\dmorgan\\AppData"),
        ("Account Name:\t\tpgustavo", "Account Name:\t\tnkaur"),
        ("HKLM\\SYSTEM\\CurrentControlSet", "HKLM\\SYSTEM\\CurrentControlSet"),
        ("win-dc-10", "win-dc-10"),
    ],
    ids=[
        "full computer name",
        "short computer name, any case",
        "computer name cut to 15 characters",
        "domain and user",
        "built-in account becomes a company user",
        "8.3 short user name in a path",
        "lab-only user anywhere",
        "built-in name that is not an account",
        "only whole names",
    ],
)
def test_renames_every_spelling(text, expected):
    assert rename(_detection(text)).events[0]["Message"] == expected


def test_renames_the_alert_computer():
    assert rename(_detection("")).host == "SRV-DC-01"
