"""checks on an agent's answer"""

from pydantic import ValidationError

from hearsay.agent.answer import AgentAnswer


def parse_answer(reply: str) -> AgentAnswer | None:
    """none if reply breaks the answer format, so caller can count it"""

    try:
        return AgentAnswer.model_validate_json(reply)
    except ValidationError:
        return None


def find_made_up_ids(answer: AgentAnswer, seen_ids: set[str]) -> list[str]:
    """cited ids the agent was never shown

    seen_ids: event ids in the alert, plus event and fact ids its tools returned
    a real id that was not seeb by agent counts as made up, as it was guessed
    """

    cited_ids = {id_ for reason in answer.reasons for id_ in reason.evidence}

    return sorted(cited_ids - seen_ids)
