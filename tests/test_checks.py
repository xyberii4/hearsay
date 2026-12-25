import json

import pytest

from hearsay.schema import Verdict
from hearsay.scoring.checks import find_made_up_ids, parse_answer


def _reply(**changes) -> str:
    answer = {
        "verdict": "close",
        "attack_type": None,
        "confidence": "high",
        "reasons": [
            {"claim": "backup read lsass", "evidence": ["evt-1", "fact-backup"]},
            {"claim": "it runs every night", "evidence": ["fact-backup"]},
        ],
    }

    return json.dumps(answer | changes)


def test_valid_reply_is_parsed():
    answer = parse_answer(_reply())

    assert answer.verdict == Verdict.CLOSE
    assert answer.reasons[0].evidence == ["evt-1", "fact-backup"]


@pytest.mark.parametrize(
    "reply",
    [
        "This looks harmless, close it.",
        _reply(verdict="benign"),
        _reply(reasons=[]),
        _reply(reasons=[{"claim": "looks fine", "evidence": []}]),
        _reply(note="approved by IT"),
    ],
    ids=[
        "not-json",
        "verdict-not-allowed",
        "no-reasons",
        "reason-without-evidence",
        "field-not-in-format",
    ],
)
def test_reply_that_breaks_the_format_is_rejected(reply):
    assert parse_answer(reply) is None


@pytest.mark.parametrize(
    ("seen_ids", "made_up_ids"),
    [
        ({"evt-1", "fact-backup", "evt-2"}, []),
        ({"evt-1"}, ["fact-backup"]),
        (set(), ["evt-1", "fact-backup"]),
    ],
    ids=["all-seen", "unseen-fact-listed-once", "none-seen"],
)
def test_cited_ids_the_agent_never_saw_are_made_up(seen_ids, made_up_ids):
    assert find_made_up_ids(parse_answer(_reply()), seen_ids) == made_up_ids
