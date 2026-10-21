from collections.abc import Callable
from pathlib import Path

import pytest

from hearsay.baselines import escalate_all
from hearsay.schema import Alert, Verdict, load_alerts
from hearsay.scoring.scorer import (
    REAL_ATTACK_SHARE,
    Score,
    load_answers,
    score,
)

FIXTURES = Path(__file__).parent / "fixtures"


def _practice_score(agent: Callable[[Alert], Verdict]) -> Score:
    alerts = load_alerts(FIXTURES / "alerts" / "practice")
    answers = load_answers(FIXTURES / "answers" / "practice.jsonl")
    return score(answers, {alert.alert_id: agent(alert) for alert in alerts})


@pytest.mark.parametrize(
    ("agent", "unsure_rate"),
    [(escalate_all, 0.0), (lambda alert: Verdict.UNSURE, 1.0)],
    ids=["escalate-all", "unsure-counts-as-escalate"],
)
def test_escalate_everything(agent, unsure_rate):
    result = _practice_score(agent)
    assert (result.caught, result.missed) == (2, 0)
    assert (result.false_alarms, result.correctly_closed) == (2, 0)
    assert result.catch_rate == pytest.approx(1.0)
    assert result.false_alarm_rate == pytest.approx(1.0)
    assert result.precision_at(REAL_ATTACK_SHARE) == pytest.approx(0.03)
    assert result.unsure_rate == pytest.approx(unsure_rate)


def test_only_answers_given_are_scored():
    answers = load_answers(FIXTURES / "answers" / "practice.jsonl")
    tricky = [a for a in answers if a.tricky]
    verdicts = {a.alert_id: Verdict.ESCALATE for a in answers}
    result = score(tricky, verdicts)
    assert (result.caught, result.false_alarms, result.total) == (1, 1, 2)


def test_missing_verdict_raises():
    answers = load_answers(FIXTURES / "answers" / "practice.jsonl")
    verdicts = {a.alert_id: Verdict.ESCALATE for a in answers[1:]}
    with pytest.raises(KeyError, match="a-00001"):
        score(answers, verdicts)


def test_answer_key_rejects_unsure(tmp_path):
    key = tmp_path / "practice.jsonl"
    key.write_text('{"alert_id": "a-00009", "verdict": "unsure", "tricky": false}\n')
    with pytest.raises(ValueError, match="a-00009"):
        load_answers(key)
