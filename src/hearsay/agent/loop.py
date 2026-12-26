"""agent loop"""

import json
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from openai import OpenAI
from pydantic_core import to_json

from hearsay.agent.answer import AgentAnswer
from hearsay.agent.audit import CallLog
from hearsay.agent.model import (
    MAX_ALERT_TOKENS,
    ModelSession,
    TokenLimitReached,
    ToolCall,
)
from hearsay.agent.prompts import NO_TOOL_CALLED, SYSTEM_PROMPT
from hearsay.agent.tool_calls import (
    SUBMIT_ANSWER,
    TOOL_DEFINITIONS,
    ToolCallError,
    read_tool_input,
    result_ids,
    run_tool,
)
from hearsay.agent.tools import Events, Facts
from hearsay.schema import Alert
from hearsay.scoring.checks import parse_answer

# model replies per alert
MAX_STEPS = 10


class Ending(StrEnum):
    ANSWERED = "answered"
    STEP_LIMIT = "step_limit"
    TOKEN_LIMIT = "token_limit"


@dataclass(frozen=True)
class AgentRun:
    """one run on one alert"""

    alert_id: str
    ended: Ending
    answer: AgentAnswer | None  # none if limit was reached first
    seen_ids: set[str]  # events and facts the model was shown before answering
    rejected_answers: int  # answers that broke the format
    steps: int
    tokens_used: int


class Agent:
    def __init__(
        self,
        client: OpenAI,
        model: str,
        events: Events,
        facts: Facts,
        log_path: Path,
        max_alert_tokens: int = MAX_ALERT_TOKENS,
    ):
        self._client = client
        self._model = model
        self._events = events
        self._facts = facts
        self._log_path = log_path
        self._max_alert_tokens = max_alert_tokens
        self._system_prompt = SYSTEM_PROMPT.format(
            company=_as_text(facts.company), max_steps=MAX_STEPS
        )

    def triage(self, alert: Alert) -> AgentRun:
        session = ModelSession(self._client, self._model, self._max_alert_tokens)
        # tool definitions reads count as prompt
        log = CallLog(
            self._log_path,
            alert.alert_id,
            self._model,
            self._system_prompt + json.dumps(TOOL_DEFINITIONS),
        )

        messages: list[dict[str, Any]] = []
        seen_ids = {self._facts.company.id, *alert.event_ids}
        answer = None
        ended = Ending.STEP_LIMIT
        steps = rejected_answers = 0

        def send(message: dict[str, Any]):
            log.log_message(message)
            messages.append(message)

        send({"role": "system", "content": self._system_prompt})
        send({"role": "user", "content": _as_text(alert)})

        while steps < MAX_STEPS:
            try:
                reply = session.ask(messages, TOOL_DEFINITIONS)
            except TokenLimitReached:
                ended = Ending.TOKEN_LIMIT
                break

            steps += 1
            log.log_reply(reply.response)

            # an answer ends the run, so tools called beside it are not run
            submitted = [c for c in reply.tool_calls if c.name == SUBMIT_ANSWER]
            if submitted:
                answer = parse_answer(submitted[0].arguments)
                if answer:
                    ended = Ending.ANSWERED
                    break
                rejected_answers += 1

            # providers refuse assistant messages with no text or tool calls
            if reply.text or reply.tool_calls:
                messages.append(reply.message)

            if not reply.tool_calls:
                send({"role": "user", "content": NO_TOOL_CALLED})

            # every call needs result otherwise next req is rejected
            for call in reply.tool_calls:
                content, shown_ids = self._run_call(call, log)
                seen_ids |= shown_ids
                send({"role": "tool", "tool_call_id": call.id, "content": content})

        log.log_end(ended, session.tokens_used)

        return AgentRun(
            alert.alert_id,
            ended,
            answer,
            seen_ids,
            rejected_answers,
            steps,
            session.tokens_used,
        )

    def _run_call(self, call: ToolCall, log: CallLog) -> tuple[str, set[str]]:
        """returns tool result and the ids"""

        try:
            tool_input = read_tool_input(call)
        except ToolCallError as err:
            return _as_text({"error": str(err)}), set()

        result = run_tool(tool_input, self._events, self._facts)
        log.log_tool_call(call.name, tool_input.model_dump(), result)

        return _as_text(result), result_ids(result)


def _as_text(value: Any) -> str:
    return to_json(value).decode()
