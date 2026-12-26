import base64
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from hearsay.data_build.detections import Detection
from hearsay.data_build.scrub import check_clues, drop_lab_agent, scrub

START = datetime(2022, 1, 12, 16, 0, tzinfo=UTC)


def _detection(event: dict[str, Any], host: str = "SRV-DC-01") -> Detection:
    return Detection(
        technique="T1003.001",
        log=Path("splunk/T1003.001/atomic_red_team/windows-sysmon.json"),
        rule="Rule",
        level="high",
        host=host,
        start=START,
        end=START,
        events=[event],
    )


def _encode(command: str) -> str:
    return base64.b64encode(command.encode("utf-16-le")).decode()


def test_drops_fields_that_name_the_source():
    event = {"EventID": 1, "OriginalLogfile": "atomic.json", "RuleName": "T1053"}

    assert scrub(_detection(event)).events == [{"EventID": 1}]


def test_swaps_test_tool_text():
    event = {"Image": "C:\\AtomicRedTeam\\atomics\\T1003.001\\bin\\procdump.exe"}

    assert scrub(_detection(event)).events[0]["Image"] == "C:\\Tools\\procdump.exe"


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        (
            "C:\\AtomicRedTeam\\tmp\\atomic-red-team-local-master\\T1055.dll",
            "C:\\Tools\\tmp\\tools-local-master\\v1055.dll",
        ),
        (
            "C:\\Tools\\Public\\Get-AtomicTechnique.ps1",
            "C:\\Tools\\Public\\Get-HelperTechnique.ps1",
        ),
        ("C:\\MaliciousApp\\mal.ps1", "C:\\WorkApp\\run.ps1"),
    ],
    ids=["file named after a technique", "any other atomic name", "attack label"],
)
def test_swaps_leftover_tool_and_technique_names(path, expected):
    event = {"TargetFilename": path}

    assert scrub(_detection(event)).events[0]["TargetFilename"] == expected


def test_swaps_test_tool_text_inside_encoded_powershell():
    event = {
        "CommandLine": f"powershell -enc {_encode('Invoke-AtomicTest "T1003.001" -Cleanup')}"
    }

    assert scrub(_detection(event)).events[0]["CommandLine"] == (
        f"powershell -enc {_encode('Invoke-Runner -Cleanup')}"
    )


def test_leaves_other_base64_alone():
    blob = base64.b64encode(bytes(range(0, 256, 7))).decode()

    assert scrub(_detection({"Hashes": blob})).events[0]["Hashes"] == blob


@pytest.mark.parametrize(
    ("event", "host"),
    [
        ({"CommandLine": "schtasks /tn MordorSchtask"}, "SRV-DC-01"),
        ({"CommandLine": "echo T1059.001"}, "SRV-DC-01"),
        (
            {"CommandLine": f"powershell -enc {_encode('Invoke-AtomicTest')}"},
            "SRV-DC-01",
        ),
        ({}, "win-dc-1.attackrange.local"),
        ({"ParentCommandLine": "-File C:\\caldera_agent.ps1"}, "SRV-DC-01"),
        ({"CommandLine": "schtasks /tn evilJob"}, "SRV-DC-01"),
    ],
    ids=[
        "clue word",
        "technique id",
        "clue inside encoded powershell",
        "clue in host",
        "lab agent",
        "attack label",
    ],
)
def test_stops_on_a_clue_left(event, host):
    with pytest.raises(ValueError, match="clues left in the alerts"):
        check_clues([_detection(event, host)])


def test_passes_clean_alerts():
    check_clues([_detection({"CommandLine": "C:\\Tools\\procdump.exe -ma lsass.exe"})])


def test_drops_the_lab_agent_but_keeps_the_real_splunk():
    disguised = {"ParentImage": "C:\\Users\\Public\\splunkd.exe"}
    agent = {"Image": "C:\\Users\\Public\\Sandcat.exe"}
    real = {"Image": "C:\\Program Files\\SplunkUniversalForwarder\\bin\\splunkd.exe"}
    detection = replace(_detection({}), events=[disguised, real, agent])

    assert drop_lab_agent(detection).events == [real]
