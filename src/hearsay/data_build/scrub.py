"""removes what tells the agent an alert came from a test lab

the recordings contains file names, task names and fields name that identifies the tool or attack type
the agent must decide from the behaviour, not from those labels
"""

import base64
import binascii
import re
from dataclasses import replace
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
]

# words that point to a test lab or an attack type
CLUES = re.compile(
    r"at[o0]mic|mordor|attack.?range|snapattack|redcanary|wardog|pgustavo|"
    rf"reed_larsen|theshire|contoso|\b{_TECHNIQUE}\b",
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


def check_clues(detections: list[Detection]):
    """stop the build if any clue is left"""

    found = []

    for detection in detections:
        texts = [("host", detection.host)] + [
            (key, str(value))
            for event in detection.events
            for key, value in event.items()
        ]

        for key, text in texts:
            for plain in [text, *_decoded(text)]:
                found += [
                    f"{detection.log.parent} {key}: {match[0]}"
                    for match in CLUES.finditer(plain)
                ]

    if found:
        raise ValueError(f"clues left in the alerts: {sorted(set(found))}")


def _swap_tool_text(value: Any) -> Any:
    if not isinstance(value, str):
        return value

    return _ENCODED.sub(lambda m: _reencode(m[0]), _swap_plain(value))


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
