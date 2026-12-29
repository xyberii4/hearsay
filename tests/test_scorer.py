from collections.abc import Callable
from pathlib import Path

import pytest

from hearsay.baselines import escalate_all
from hearsay.schema import Alert, Verdict, load_alerts
from hearsay.scoring.scorer import (
    REAL_ATTACK_SHARE,
    Answer,
    Score,
    load_answers,
    rate_range,
    score,
)

FIXTURES = Path(__file__).parent / "fixtures"


def _dev_score(agent: Callable[[Alert], Verdict]) -> Score:
    alerts = load_alerts(FIXTURES / "alerts" / "dev")
    answers = load_answers(FIXTURES / "answers" / "dev.jsonl")
    return score(answers, {alert.alert_id: agent(alert) for alert in alerts})


@pytest.mark.parametrize(
    ("agent", "unsure_rate"),
    [(escalate_all, 0.0), (lambda alert: Verdict.UNSURE, 1.0)],
    ids=["escalate-all", "unsure-counts-as-escalate"],
)
def test_escalate_everything(agent, unsure_rate):
    result = _dev_score(agent)
    assert (result.caught, result.missed) == (2, 0)
    assert (result.false_alarms, result.correctly_closed) == (2, 0)
    assert result.catch_rate == pytest.approx(1.0)
    assert result.false_alarm_rate == pytest.approx(1.0)
    assert result.precision_at(REAL_ATTACK_SHARE) == pytest.approx(0.03)
    assert result.unsure_rate == pytest.approx(unsure_rate)


def test_only_answers_given_are_scored():
    answers = load_answers(FIXTURES / "answers" / "dev.jsonl")
    tricky = [a for a in answers if a.tricky]
    verdicts = {a.alert_id: Verdict.ESCALATE for a in answers}
    result = score(tricky, verdicts)
    assert (result.caught, result.false_alarms, result.total) == (1, 1, 2)


def test_missing_verdict_raises():
    answers = load_answers(FIXTURES / "answers" / "dev.jsonl")
    verdicts = {a.alert_id: Verdict.ESCALATE for a in answers[1:]}
    with pytest.raises(KeyError, match="a-00001"):
        score(answers, verdicts)


def test_answer_key_rejects_unsure(tmp_path):
    key = tmp_path / "dev.jsonl"
    key.write_text('{"alert_id": "a-00009", "verdict": "unsure", "tricky": false}\n')
    with pytest.raises(ValueError, match="a-00009"):
        load_answers(key)


def _answers(recording: str, verdict: Verdict, count: int = 1) -> list[Answer]:
    return [
        Answer(f"{recording}-{i}", verdict, tricky=False, recording=recording)
        for i in range(count)
    ]


def test_range_redraws_whole_recordings():
    # 10 recordings of 4 alerts, with every alert of one recording missed
    # times that recording is picked is binomial(10, 0.1): P(>=3) = 7%, P(>=4) = 1.3%
    # so low end of range is 3 of 10 missed = 0.7
    # picking single alerts instead would give about 0.8
    answers = [a for i in range(10) for a in _answers(f"r{i}", Verdict.ESCALATE, 4)]
    verdicts = {
        a.alert_id: Verdict.CLOSE if a.recording == "r0" else Verdict.ESCALATE
        for a in answers
    }

    low, high = rate_range(answers, verdicts, lambda s: s.catch_rate)

    assert (low, high) == pytest.approx((0.7, 1.0))


def test_range_skips_redraws_where_the_rate_is_undefined():
    # a quarter of random test sets hold only the attack, so have no false alarm rate
    answers = _answers("attack", Verdict.ESCALATE) + _answers("quiet", Verdict.CLOSE)
    verdicts = {a.alert_id: Verdict.ESCALATE for a in answers}

    result = rate_range(answers, verdicts, lambda s: s.false_alarm_rate)

    assert result == pytest.approx((1.0, 1.0))


def test_no_range_when_the_rate_is_undefined():
    answers = _answers("attack", Verdict.ESCALATE)
    verdicts = {a.alert_id: Verdict.ESCALATE for a in answers}

    assert rate_range(answers, verdicts, lambda s: s.false_alarm_rate) is None
