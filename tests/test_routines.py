import json
from datetime import UTC, datetime

import pytest

from hearsay.routines import find_fitting_routines, load_routines
from hearsay.schema import Alert

# 2 march 2026 is a monday
MONDAY_0215 = datetime(2026, 3, 2, 2, 15, tzinfo=UTC)

BACKUP = {
    "id": "fact-backup",
    "accounts": ["svc_backup"],
    "hosts": ["SRV-01"],
    "days": ["Mon"],
    "from": "02:00",
    "to": "02:30",
}


def make_alert(host="SRV-01", user="svc_backup", time=MONDAY_0215):
    return Alert("a-1", time, "rule", "high", "T1003", host, user, {}, [])


@pytest.fixture
def routines(tmp_path):
    path = tmp_path / "facts.json"
    path.write_text(json.dumps({"routines": [BACKUP]}))

    return load_routines(path)


@pytest.mark.parametrize(
    "alert",
    [
        make_alert(),
        make_alert(host="srv-01", user="SVC_Backup"),
        make_alert(time=MONDAY_0215.replace(minute=0)),
        make_alert(time=MONDAY_0215.replace(minute=30, second=59)),
    ],
    ids=["all match", "other letter case", "first minute", "end of last minute"],
)
def test_routine_fits(alert, routines):
    assert [r.id for r in find_fitting_routines(alert, routines)] == ["fact-backup"]


@pytest.mark.parametrize(
    "alert",
    [
        make_alert(host="SRV-02"),
        make_alert(user="jtan"),
        make_alert(user=""),
        make_alert(time=MONDAY_0215.replace(day=3)),
        make_alert(time=MONDAY_0215.replace(hour=1, minute=59)),
        make_alert(time=MONDAY_0215.replace(minute=31)),
    ],
    ids=["computer", "account", "no account", "day", "too early", "too late"],
)
def test_one_mismatch_rules_routine_out(alert, routines):
    assert find_fitting_routines(alert, routines) == []
