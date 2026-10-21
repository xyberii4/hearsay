"""dummy agents"""

from hearsay.schema import Alert, Verdict


def escalate_all(alert: Alert) -> Verdict:
    return Verdict.ESCALATE


def close_all(alert: Alert) -> Verdict:
    return Verdict.CLOSE
