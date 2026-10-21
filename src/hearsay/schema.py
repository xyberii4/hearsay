"""alert format"""

import json
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from pathlib import Path


class Verdict(StrEnum):
    ESCALATE = "escalate"
    CLOSE = "close"
    UNSURE = "unsure"


@dataclass(frozen=True)
class Alert:
    alert_id: str
    time: datetime
    rule: str
    severity: str
    attack_type: str
    host: str
    user: str
    details: dict[str, str]
    event_ids: list[str]


def load_alerts(folder: Path) -> list[Alert]:
    alerts = []
    for path in sorted(folder.glob("*.json")):
        fields = json.loads(path.read_text())
        fields["time"] = datetime.fromisoformat(fields["time"])
        alerts.append(Alert(**fields))
    return alerts
