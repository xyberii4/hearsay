"""connects model tool calls to tools"""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    ValidationError,
    model_validator,
)

from hearsay.agent import prompts
from hearsay.agent.answer import AgentAnswer
from hearsay.agent.model import ToolCall
from hearsay.agent.tools import (
    EntityLookup,
    EventKind,
    Events,
    EventSearch,
    Facts,
    ProcessTree,
)

SUBMIT_ANSWER = "submit_answer"


class ToolCallError(Exception):
    """call cannot be run; the message is sent back to the model"""


def _default_to_utc(time: datetime) -> datetime:
    return time if time.tzinfo else time.replace(tzinfo=UTC)


UtcTime = Annotated[datetime, AfterValidator(_default_to_utc)]


class ToolInput(BaseModel):
    # reject unknown fields: if "user" were ignored, model would take
    # results for every user as filtered to one
    model_config = ConfigDict(frozen=True, extra="forbid")


class SearchEvents(ToolInput):
    host: str
    start: UtcTime
    end: UtcTime
    kind: EventKind | None = None

    @model_validator(mode="after")
    def _check_order(self):
        # a reversed range would come back empty, as if nothing had happened
        if self.start > self.end:
            raise ValueError("start is after end")

        return self


class GetProcessTree(ToolInput):
    event_id: str


class LookupEntity(ToolInput):
    name: str


@dataclass(frozen=True)
class _Tool:
    description: str
    input_type: type[BaseModel]


LOOKUP_TOOLS = {
    "search_events": _Tool(prompts.SEARCH_EVENTS, SearchEvents),
    "get_process_tree": _Tool(prompts.GET_PROCESS_TREE, GetProcessTree),
    "lookup_entity": _Tool(prompts.LOOKUP_ENTITY, LookupEntity),
}

# the answer is a tool too, so the model gets its format as a schema
TOOL_DEFINITIONS = [
    {
        "type": "function",
        "function": {
            "name": name,
            "description": tool.description,
            "parameters": tool.input_type.model_json_schema(),
        },
    }
    for name, tool in (
        LOOKUP_TOOLS | {SUBMIT_ANSWER: _Tool(prompts.SUBMIT_ANSWER, AgentAnswer)}
    ).items()
]


def read_tool_input(call: ToolCall) -> ToolInput:
    if call.name == SUBMIT_ANSWER:
        raise ToolCallError("answer does not match the format of submit_answer")

    tool = LOOKUP_TOOLS.get(call.name)
    if tool is None:
        raise ToolCallError(f"no tool named {call.name}")

    try:
        return tool.input_type.model_validate_json(call.arguments)
    except ValidationError as err:
        problems = [
            f"{'.'.join(map(str, error['loc'])) or 'input'}: {error['msg']}"
            for error in err.errors()
        ]
        raise ToolCallError("; ".join(problems)) from err


def run_tool(
    tool_input: ToolInput, events: Events, facts: Facts
) -> EventSearch | ProcessTree | EntityLookup:
    match tool_input:
        case SearchEvents(host=host, start=start, end=end, kind=kind):
            return events.search_events(host, start, end, kind)
        case GetProcessTree(event_id=event_id):
            return events.get_process_tree(event_id)
        case LookupEntity(name=name):
            return facts.lookup_entity(name)

    raise TypeError(f"no tool takes a {type(tool_input).__name__}")


def result_ids(result: EventSearch | ProcessTree | EntityLookup) -> set[str]:
    """ids of the events and facts a tool result shows"""

    match result:
        case EventSearch():
            return {event.id for event in result.events}
        case EntityLookup():
            return {fact.id for fact in result.facts}
        case ProcessTree():
            shown = [result.process, result.parent, *result.children]
            return {event.id for event in shown if event}
