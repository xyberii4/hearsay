"""settings read from env, see .env.example"""

import os
from dataclasses import dataclass, field


@dataclass(frozen=True)
class ModelSettings:
    base_url: str
    api_key: str = field(repr=False)  # keep key out of logs and tracebacks
    name: str


def load_model_settings() -> ModelSettings:
    return ModelSettings(
        base_url=os.environ["MODEL_BASE_URL"],
        api_key=os.environ["MODEL_API_KEY"],
        name=os.environ["MODEL_NAME"],
    )
