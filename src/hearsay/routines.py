"""matches alerts to company routines"""

import json
from dataclasses import dataclass
from pathlib import Path

from hearsay.schema import Alert


@dataclass(frozen=True)
class Routine:
    id: str
    accounts: list[str]
    hosts: list[str]
    days: list[str]  # three-letter names eg Mon
    start: str  # HH:MM, utc
    end: str  # HH:MM, utc, includes the whole of that minute


def load_routines(path: Path) -> list[Routine]:
    return [
        Routine(
            id=record["id"],
            accounts=record["accounts"],
            hosts=record["hosts"],
            days=record["days"],
            start=record["from"],
            end=record["to"],
        )
        for record in json.loads(path.read_text())["routines"]
    ]


def find_fitting_routines(alert: Alert, routines: list[Routine]) -> list[Routine]:
    """routines whose computer, account, day and time all fit the alert

    does not compare the program or command, so a real attack can fit
    an alert with no account fits nothing
    """

    return [routine for routine in routines if _fits(alert, routine)]


def _fits(alert: Alert, routine: Routine) -> bool:
    # windows names are not case-sensitive
    return (
        alert.host.lower() in {host.lower() for host in routine.hosts}
        and alert.user.lower() in {account.lower() for account in routine.accounts}
        and f"{alert.time:%a}" in routine.days
        and routine.start <= f"{alert.time:%H:%M}" <= routine.end
    )
