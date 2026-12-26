"""calls the model set in .env, to check it works with the agent

make check-model
"""

import pytest

from hearsay.agent.model import ModelSession, connect
from hearsay.config import load_model_settings

LOOKUP = {
    "type": "function",
    "function": {
        "name": "lookup_entity",
        "description": "Look up a person or computer in the company records.",
        "parameters": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
    },
}


@pytest.mark.live
def test_model_calls_a_tool_then_reads_its_result():
    settings = load_model_settings()
    session = ModelSession(connect(settings), settings.name)
    messages = [
        {
            "role": "user",
            "content": "Use lookup_entity to find which team jtan is in."
            " Reply with the team name only.",
        }
    ]

    asked = session.ask(messages, [LOOKUP])
    assert [call.name for call in asked.tool_calls] == ["lookup_entity"]

    messages += [
        asked.message,
        {
            "role": "tool",
            "tool_call_id": asked.tool_calls[0].id,
            "content": '{"username": "jtan", "team": "Finance"}',
        },
    ]
    answered = session.ask(messages, [LOOKUP])

    assert "finance" in answered.text.lower()
    print(f"{settings.name}: {session.tokens_used} tokens")
