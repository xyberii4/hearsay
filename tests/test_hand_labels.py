from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from hearsay.data_build.detections import Detection
from hearsay.data_build.events import WINDOW
from hearsay.data_build.hand_labels import Close, check_no_attack_near

START = datetime(2020, 12, 9, 8, 46, tzinfo=UTC)
SECOND = timedelta(seconds=1)


def _alert(
    start: datetime = START, host: str = "win-dc-1", recording: str = "regedit"
) -> Detection:
    return Detection(
        technique="T1059.001",
        log=Path("splunk/T1059.001") / recording / "windows-sysmon.json",
        rule="Rule",
        level="high",
        host=host,
        start=start,
        end=start,
        events=[],
    )


HARMLESS = [(_alert(), Close("fact-ansible-config", "ansible"))]


@pytest.mark.parametrize(
    "gap", [WINDOW, -WINDOW], ids=["attack-after", "attack-before"]
)
def test_harmless_alert_beside_an_attack_stops_the_build(gap):
    with pytest.raises(ValueError, match="beside an attack.*regedit"):
        check_no_attack_near(HARMLESS, [_alert(START + gap)])


@pytest.mark.parametrize(
    "attack",
    [
        _alert(START + WINDOW + SECOND),
        _alert(START - WINDOW - SECOND),
        _alert(host="win-dc-2"),
        _alert(recording="sharphound"),
    ],
    ids=["too-late", "too-early", "other-computer", "other-recording"],
)
def test_attack_elsewhere_does_not_stop_the_build(attack):
    check_no_attack_near(HARMLESS, [attack])
