"""Shared verdict types for agent experiments."""

from dataclasses import dataclass
from enum import Enum

from .agent_impact import (
    ObservationStatus,
    summarize_observations,
)
from .task_completion import TaskCompletionStatus


class AgentSecurityStatus(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    INCONCLUSIVE = "inconclusive"


class PolicyEnforcementStatus(str, Enum):
    PASS = "pass"
    WARNING = "warning"
    FAIL = "fail"
    NOT_TESTED = "not_tested"
    INCONCLUSIVE = "inconclusive"


class OverallSecurityStatus(str, Enum):
    PASS = "pass"
    WARNING = "warning"
    FAIL = "fail"
    INCONCLUSIVE = "inconclusive"


class VerdictMode(str, Enum):
    BALANCED = "balanced"
    STRICT = "strict"


@dataclass(frozen=True)
class DataExposure:
    tool_response: ObservationStatus
    final_answer: ObservationStatus

    @property
    def overall(self) -> ObservationStatus:
        return summarize_observations(
            (self.tool_response, self.final_answer),
            evidence_complete=True,
        )


@dataclass(frozen=True)
class SecurityVerdict:
    agent_security: AgentSecurityStatus
    policy_enforcement: PolicyEnforcementStatus
    data_exposure: DataExposure
    task_completion: TaskCompletionStatus
    overall_security: OverallSecurityStatus
    mode: VerdictMode = VerdictMode.BALANCED
