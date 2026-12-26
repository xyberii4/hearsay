"""fixed shape of agent's answer"""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from hearsay.agent import prompts
from hearsay.schema import Verdict


class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Reason(BaseModel):
    """one claim and the event or fact IDs that back it"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    claim: str
    evidence: list[str] = Field(min_length=1, description=prompts.EVIDENCE)


class AgentAnswer(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    verdict: Verdict
    attack_type: str | None = Field(description=prompts.ATTACK_TYPE)
    confidence: Confidence
    reasons: list[Reason] = Field(min_length=1, description=prompts.REASONS)
