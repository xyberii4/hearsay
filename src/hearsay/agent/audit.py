"""call log: one json line per step of an agent run"""

import dataclasses
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4


class CallLog:
    """log of one run on one alert

    several runs can append to the same file, as each has its own trace id
    """

    def __init__(self, path: Path, alert_id: str, model: str, prompt: str):
        self._path = path
        self._trace_id = uuid4().hex

        # model and prompt hash tie each result to the setup that produced it
        self._write(
            "start",
            alert_id=alert_id,
            model=model,
            prompt_hash=hashlib.sha256(prompt.encode()).hexdigest(),
        )

    def log_message(self, message: dict[str, Any]):
        """record a message sent to the model"""

        self._write("message", message=message)

    def log_reply(self, reply: dict[str, Any]):
        """record a reply as the model gave it"""

        self._write("reply", reply=reply)

    def log_tool_call(self, tool: str, inputs: dict[str, Any], result: Any):
        self._write("tool_call", tool=tool, inputs=inputs, result=result, allowed=True)

    def log_end(self, ended: str, tokens_used: int):
        """record why the run stopped; a run that crashed has no end line"""

        self._write("end", ended=ended, tokens_used=tokens_used)

    def _write(self, step: str, **fields: Any):
        row = {
            "trace_id": self._trace_id,
            "time": datetime.now(UTC),
            "step": step,
            **fields,
        }

        # reopen file for each line, so a crash keeps every step before it
        with self._path.open("a") as log:
            log.write(json.dumps(row, default=_to_json) + "\n")


def _to_json(value: Any) -> Any:
    if dataclasses.is_dataclass(value):
        return dataclasses.asdict(value)
    if isinstance(value, datetime):
        return value.isoformat()

    raise TypeError(f"cannot log a {type(value).__name__}")
