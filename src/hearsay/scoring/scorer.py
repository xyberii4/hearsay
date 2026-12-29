"""marks verdicts against answer key"""

import json
import random
from collections import defaultdict
from collections.abc import Callable
from dataclasses import astuple, dataclass
from pathlib import Path

from hearsay.schema import Verdict

REAL_ATTACK_SHARE = 0.03

# random test sets made to work out a range
REDRAWS = 10_000

SEED = 2026


@dataclass(frozen=True)
class Answer:
    alert_id: str
    verdict: Verdict
    tricky: bool
    recording: str  # recorded attack or activity the alert came from
    fact: str | None = None  # the fact that explains a close


def load_answers(path: Path) -> list[Answer]:
    answers = []

    for line in path.read_text().splitlines():
        fields = json.loads(line)
        fields["verdict"] = Verdict(fields["verdict"])

        if fields["verdict"] == Verdict.UNSURE:
            raise ValueError(f"{fields['alert_id']}: the answer key cannot say unsure")

        answers.append(Answer(**fields))

    return answers


@dataclass(frozen=True)
class Score:
    caught: int  # should escalate, did
    missed: int  # should escalate, closed
    false_alarms: int  # should close, escalated
    correctly_closed: int  # should close, did
    unsure: int  # counted as escalate

    @property
    def total(self) -> int:
        return self.caught + self.missed + self.false_alarms + self.correctly_closed

    @property
    def catch_rate(self) -> float | None:
        return _share(self.caught, self.caught + self.missed)

    @property
    def false_alarm_rate(self) -> float | None:
        return _share(self.false_alarms, self.false_alarms + self.correctly_closed)

    @property
    def unsure_rate(self) -> float | None:
        return _share(self.unsure, self.total)

    def precision_at(self, attack_share: float) -> float | None:
        if self.catch_rate is None or self.false_alarm_rate is None:
            return None

        real = attack_share * self.catch_rate
        harmless = (1 - attack_share) * self.false_alarm_rate

        return real / (real + harmless) if real + harmless else None


def _share(part: int, whole: int) -> float | None:
    return part / whole if whole else None


def score(answers: list[Answer], verdicts: dict[str, Verdict]) -> Score:
    caught = missed = false_alarms = correctly_closed = unsure = 0

    for answer in answers:
        verdict = verdicts[answer.alert_id]

        if verdict == Verdict.UNSURE:
            unsure += 1

        escalated = verdict != Verdict.CLOSE

        if answer.verdict == Verdict.ESCALATE:
            if escalated:
                caught += 1
            else:
                missed += 1
        elif escalated:
            false_alarms += 1
        else:
            correctly_closed += 1

    return Score(caught, missed, false_alarms, correctly_closed, unsure)


def rate_range(
    answers: list[Answer],
    verdicts: dict[str, Verdict],
    rate: Callable[[Score], float | None],
) -> tuple[float, float] | None:
    """estimate how far a rate could move with a different test set (cluster bootstrap)
    returns low and high end of 95% range, or None if rate is undefined

    builds many random test sets by picking recordings with repeats, and scores each
    picks whole recordings, as alerts from same recording tend to be right or wrong together
    range has no width if every recording has same rate, so it can look too certain
    """

    if rate(score(answers, verdicts)) is None:
        return None

    # score each recording once
    by_recording = defaultdict(list)
    for answer in answers:
        by_recording[answer.recording].append(answer)

    counts = [astuple(score(group, verdicts)) for group in by_recording.values()]
    rng = random.Random(SEED)

    # rate of each random test set
    rates = []
    for _ in range(REDRAWS):
        drawn = rng.choices(counts, k=len(counts))
        redrawn = rate(Score(*map(sum, zip(*drawn, strict=True))))

        # undefined if test set has no attacks, or no harmless alerts
        if redrawn is not None:
            rates.append(redrawn)

    # drop lowest and highest 2.5%
    rates.sort()

    return rates[int(0.025 * len(rates))], rates[int(0.975 * len(rates))]
