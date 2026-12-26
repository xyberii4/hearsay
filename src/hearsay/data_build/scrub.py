"""removes what tells the agent an alert came from a test lab

the recordings contains file names, task names and fields name that identifies the tool or attack type
the agent must decide from the behaviour, not from those labels
"""

import base64
import binascii
import re
from dataclasses import replace
from functools import cache
from typing import Any

from hearsay.data_build.detections import Detection

# OriginalLogfile: zircolite's name for the recording file
# tags, host, port: added by the otrf collector
# RuleName: sysmon's config labels events with technique ids
SOURCE_FIELDS = {"OriginalLogfile", "tags", "host", "port", "RuleName"}

_TECHNIQUE = r"T\d{4}(?:\.\d{3})?"

TOOL_TEXT = [
    # atomic red team's download links and folders
    (r"redcanaryco/atomic-red-team", "toolbox-dev/utils"),
    (r"redcanaryco/invoke-atomicredteam", "toolbox-dev/runner"),
    (rf"atomics/({_TECHNIQUE})/\1\.md", "README.md"),
    (rf"/raw/[0-9a-f]{{40}}/atomics/{_TECHNIQUE}/(?:bin|src)/", "/raw/main/"),
    (r"ARTifacts/Misc/", "misc/"),
    (rf"\\atomics\\{_TECHNIQUE}\\(?:bin|src)\\", r"\\"),
    # atomic red team's test runner, often inside encoded powershell
    (r"Invoke-AtomicRedTeam", "Runner"),
    (r"Install-AtomicRedTeam", "Install-Runner"),
    (r"AtomicsFolder", "ToolsFolder"),
    (rf'Invoke-AtomicTest "{_TECHNIQUE}"', "Invoke-Runner"),
    (r"atc_execution", "run_log"),
    # atomic red team's own files, tasks, registry values and password
    (r"C:\\AtomicRedTeam\\", r"C:\\Tools\\"),
    (r"AtomicRedTeam", "SysHelper"),
    (r"Atomic Red Team", "SysHelper"),
    (r"Atomic-license", "license"),
    (r"AtomicTask", "UpdateTask"),
    (r"Atomic task", "Update task"),
    (r"At0micStrong", "Spr1ngTime24"),
    # task names that carry the dataset or the technique
    (r"MordorSchtask", "DailySync"),
    (r"MordorElevated", "UserInit"),
    (r"T\d{4}_\d{3}_", ""),
    # atomic red team's install folders, raw links and test harness, seen around the alerts
    (r"atomic-red-team-new_atomic_T\d{4}_\d{3}", "tools-new"),
    (r"atomic-red-team-", "tools-"),
    (rf"/master/atomics/{_TECHNIQUE}/(?:bin|src)/", "/main/"),
    (r"AtomicTestHarnesses", "TestHarnesses"),
    (r"AtomicTest", "SelfTest"),
    # names that call themselves an attack; real tool names such as mimikatz stay
    (r"\bmal\.ps1", "run.ps1"),
    (r"MaliciousApp", "WorkApp"),
    (r"MaliciousToolkit", "WorkToolkit"),
    (r"maliciousService", "HelperService"),
    (r"evilTask", "DailyTask"),
    (r"\bevil\.sct", "setup.sct"),
    (r"\bevil\.example\.com", "files.example.com"),
    # last, anything still named after atomic red team or a technique,
    # e.g. its test files T1055.dll and Get-AtomicTechnique.ps1
    (r"Atomic", "Helper"),
    (r"\bT(?=\d{4}\b)", "v"),
]

# caldera, the attack tool installed on splunk's lab computers before recording
# its splunkd.exe is a disguise: the real one is in program files
_LAB_AGENT = r"caldera|sandcat|Users\\Public\\splunkd"

# words that point to a test lab or an attack type
CLUES = re.compile(
    r"at[o0]mic|mordor|attack.?range|snapattack|redcanary|wardog|pgustavo|"
    rf"reed_larsen|theshire|contoso|\bmal\.ps1|malicious|\bevil|{_LAB_AGENT}|\b{_TECHNIQUE}\b",
    re.IGNORECASE,
)

# a base64 run long enough to hold a command, e.g. powershell -enc …
_ENCODED = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{20,}={0,2}")


def scrub(detection: Detection) -> Detection:
    """drop the source fields and swap test-tool text in every event"""

    events = [
        {k: _swap_tool_text(v) for k, v in event.items() if k not in SOURCE_FIELDS}
        for event in detection.events
    ]

    return replace(detection, events=events)


def drop_lab_agent(detection: Detection) -> Detection:
    """drop events from lab's own agent, as it is not part of the recorded attack"""

    events = [
        event
        for event in detection.events
        if not any(
            re.search(_LAB_AGENT, str(value), re.IGNORECASE) for value in event.values()
        )
    ]

    return replace(detection, events=events)


def check_clues(detections: list[Detection]):
    """stop the build if any clue is left"""

    found = []

    for detection in detections:
        texts = [("host", detection.host)] + [
            (key, str(value))
            for event in detection.events
            for key, value in event.items()
        ]

        found += [
            f"{detection.log.parent} {key}: {clue}"
            for key, text in texts
            for clue in _clues(text)
        ]

    if found:
        raise ValueError(f"clues left in the alerts: {sorted(set(found))}")


# events repeat the same values many times, e.g. a program path, so each is worked out once
@cache
def _swap_tool_text(value: Any) -> Any:
    if not isinstance(value, str):
        return value

    return _ENCODED.sub(lambda m: _reencode(m[0]), _swap_plain(value))


@cache
def _clues(text: str) -> list[str]:
    return [m[0] for plain in [text, *_decoded(text)] for m in CLUES.finditer(plain)]


def _swap_plain(text: str) -> str:
    for pattern, swap in TOOL_TEXT:
        text = re.sub(pattern, swap, text, flags=re.IGNORECASE)

    return text


def _reencode(blob: str) -> str:
    """swap tool text inside an encoded powershell command, and encode it again"""

    text = _decode(blob)

    if text is None or _swap_plain(text) == text:
        return blob

    return base64.b64encode(_swap_plain(text).encode("utf-16-le")).decode()


def _decoded(text: str) -> list[str]:
    return [t for blob in _ENCODED.findall(text) if (t := _decode(blob)) is not None]


def _decode(blob: str) -> str | None:
    """the command in base64 run, or none if not encoded text

    powershell encodes commands as utf-16
    """

    try:
        text = base64.b64decode(blob, validate=True).decode("utf-16-le")
    except (binascii.Error, UnicodeDecodeError):
        return None

    readable = text.isascii() and all(c.isprintable() or c in "\r\n\t" for c in text)

    return text if readable else None
