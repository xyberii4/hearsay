from datetime import UTC, datetime
from pathlib import Path


from hearsay.data_build.detections import Detection
from hearsay.data_build.split import dev_recordings

START = datetime(2022, 1, 12, 16, 0, tzinfo=UTC)


def _alerts(technique: str, folder: str, count: int) -> list[Detection]:
    return [
        Detection(
            technique=technique,
            log=Path("splunk") / technique / folder / "windows-sysmon.json",
            rule=f"Rule {i}",
            level="high",
            host="SRV-DC-01",
            start=START,
            end=START,
            events=[],
        )
        for i in range(count)
    ]


def _recording(technique: str, folder: str) -> Path:
    return Path("splunk") / technique / folder


def test_skips_a_recording_too_big_for_a_third():
    detections = (
        _alerts("T1105", "atomic_red_team", 6)
        + _alerts("T1105", "bitsadmin", 1)
        + _alerts("T1105", "download_to_pipe_exec", 1)
    )

    assert dev_recordings(detections, set()) == {
        _recording("T1105", "bitsadmin"),
        _recording("T1105", "download_to_pipe_exec"),
    }


def test_other_techniques_dont_change_a_techniques_split():
    few = [alert for folder in "abcdefghi" for alert in _alerts("T1053.005", folder, 1)]
    many = [
        alert for folder in "abcdefghi" for alert in _alerts("T1059.001", folder, 2)
    ]

    alone = dev_recordings(few, set())
    together = dev_recordings(few + many, set())

    assert len(alone) == 3
    assert {r for r in together if r.parts[1] == "T1053.005"} == alone
