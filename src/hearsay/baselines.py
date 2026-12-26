"""dummy agents"""

from hearsay.routines import Routine, find_fitting_routines
from hearsay.schema import Alert, Verdict


def escalate_all(alert: Alert) -> Verdict:
    return Verdict.ESCALATE


def close_all(alert: Alert) -> Verdict:
    return Verdict.CLOSE


def close_if_routine_fits(alert: Alert, routines: list[Routine]) -> Verdict:
    """rules only, no model"""

    if find_fitting_routines(alert, routines):
        return Verdict.CLOSE

    return Verdict.ESCALATE
