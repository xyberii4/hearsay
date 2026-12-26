"""calls llm through openai chat completions api

supports openrouter, openai, claude and local servers such as ollama
"""

from dataclasses import dataclass
from typing import Any

from openai import OpenAI

from hearsay.config import ModelSettings

# per alert, across all calls
MAX_ALERT_TOKENS = 100_000

# per call, thinking included
MAX_REPLY_TOKENS = 16_000

TIMEOUT_SECONDS = 180

MAX_RETRIES = 8


class ModelError(Exception):
    """provider answered without a usable reply"""


class TokenLimitReached(Exception):
    """alert has used up its tokens"""


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments: str  # json written by the model, may be invalid


@dataclass(frozen=True)
class Reply:
    message: dict[str, Any]  # to add to messages before the next call
    text: str | None
    tool_calls: list[ToolCall]
    response: dict[str, Any]  # full response, for call log


def connect(settings: ModelSettings) -> OpenAI:
    return OpenAI(
        base_url=settings.base_url,
        api_key=settings.api_key,
        timeout=TIMEOUT_SECONDS,
        max_retries=MAX_RETRIES,
    )


class ModelSession:
    """model calls for one alert, counted against its token limit"""

    def __init__(
        self, client: OpenAI, model: str, max_alert_tokens: int = MAX_ALERT_TOKENS
    ):
        self._client = client
        self._model = model
        self._max_alert_tokens = max_alert_tokens
        self.tokens_used = 0

    def ask(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> Reply:
        if self.tokens_used >= self._max_alert_tokens:
            raise TokenLimitReached(
                f"used {self.tokens_used} of {self._max_alert_tokens} tokens"
            )

        completion = self._client.chat.completions.create(
            model=self._model,
            messages=messages,
            tools=tools,
            max_completion_tokens=MAX_REPLY_TOKENS,
        )
        response = completion.model_dump(mode="json", exclude_none=True)

        if completion.usage:
            self.tokens_used += completion.usage.total_tokens

        # openrouter reports some provider errors with 200
        if not completion.choices or completion.choices[0].finish_reason == "error":
            raise ModelError(f"no reply from {self._model}: {response}")

        if not completion.usage:
            raise ModelError(f"no token count from {self._model}")

        message = completion.choices[0].message

        return Reply(
            message=response["choices"][0]["message"],
            text=message.content,
            tool_calls=[
                ToolCall(call.id, call.function.name, call.function.arguments)
                for call in message.tool_calls or []
            ],
            response=response,
        )
