from datetime import UTC, datetime

import pytest

from hearsay.baselines import close_if_routine_fits
from hearsay.routines import Routine
from hearsay.schema import Alert, Verdict

ROUTINE = Routine("fact-backup", ["svc_backup"], ["SRV-01"], ["Mon"], "02:00", "02:30")


@pytest.mark.parametrize(
    ("host", "verdict"),
    [("SRV-01", Verdict.CLOSE), ("SRV-02", Verdict.ESCALATE)],
    ids=["a routine fits", "no routine fits"],
)
def test_closes_only_when_routine_fits(host, verdict):
    time = datetime(2026, 3, 2, 2, 15, tzinfo=UTC)
    alert = Alert("a-1", time, "rule", "high", "T1003", host, "svc_backup", {}, [])

    assert close_if_routine_fits(alert, [ROUTINE]) == verdict
