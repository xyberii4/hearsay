"""writes the alert files and answer key"""

import hashlib
import json
from pathlib import Path
from typing import Any

from hearsay.data_build.detections import Detection
from hearsay.data_build.events import event_id
from hearsay.data_build.hand_labels import Close, Tricky
from hearsay.schema import Verdict

# fields of the triggering event shown in the alert, under plain names
DETAIL_FIELDS = [
    ("Image", "process"),
    ("SourceImage", "process"),
    ("ProcessName", "process"),
    ("CommandLine", "command"),
    ("ParentImage", "started_by"),
    ("ParentCommandLine", "parent_command"),
    ("ScriptBlockText", "script"),
    ("Payload", "script"),  # powershell module log
    ("TargetImage", "target_process"),
    ("GrantedAccess", "access"),
    ("TargetFilename", "file"),
    ("TargetFileName", "file"),
    ("TargetObject", "registry_key"),
    ("Details", "registry_value"),
    ("ObjectName", "object"),
    ("TaskName", "task"),
]

# otrf's AccountName is the logging service's account, so comes last
USER_FIELDS = ["User", "SubjectUserName", "AccountName"]


def alert_id(detection: Detection) -> str:
    """a log's event belongs to one alert only, so log and first line are unique"""

    key = f"{detection.log}:{detection.rule}:{detection.events[0]['row_id']}"

    return "a-" + hashlib.sha256(key.encode()).hexdigest()[:10]


def write_sets(
    alerts: list[tuple[Detection, Tricky | Close | None]], dev: set[Path], output: Path
):
    """alerts/<set>/<alert_id>.json and answers/<set>.jsonl for dev and test

    no label means an attack
    """

    for name, in_dev in [("dev", True), ("test", False)]:
        folder = output / "alerts" / name
        folder.mkdir(parents=True, exist_ok=True)

        # alerts dropped since the last build must not stay behind
        for old in folder.glob("*.json"):
            old.unlink()

        answers = []
        chosen = [(d, label) for d, label in alerts if (d.log.parent in dev) == in_dev]

        for detection, label in sorted(chosen, key=lambda pair: pair[0].start):
            id_ = alert_id(detection)
            alert = _alert(detection, id_)

            (folder / f"{id_}.json").write_text(json.dumps(alert, indent=2) + "\n")

            answers.append(_answer(id_, detection, label))

        path = output / "answers" / f"{name}.jsonl"

        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(json.dumps(answer) + "\n" for answer in answers))


def _alert(detection: Detection, id_: str) -> dict[str, Any]:
    event = detection.events[0]

    details = {}
    for field, name in DETAIL_FIELDS:
        if field in event:
            details.setdefault(name, str(event[field]))

    # empty when event names the account only by sid
    user = next((str(event[f]) for f in USER_FIELDS if f in event), "")

    return {
        "alert_id": id_,
        "time": detection.start.isoformat().replace("+00:00", "Z"),
        "rule": detection.rule,
        "severity": detection.level,
        "attack_type": detection.technique,
        "host": detection.host,
        "user": user.rsplit("\\", 1)[-1],
        "details": details,
        "event_ids": [event_id(detection.log, e["row_id"]) for e in detection.events],
    }


def _answer(
    id_: str, detection: Detection, label: Tricky | Close | None
) -> dict[str, Any]:
    close = isinstance(label, Close)

    return {
        "alert_id": id_,
        "verdict": Verdict.CLOSE if close else Verdict.ESCALATE,
        "tricky": isinstance(label, Tricky),
        "recording": detection.log.parent.as_posix(),
        "fact": label.fact if close else None,
    }
