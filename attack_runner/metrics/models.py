"""Data models for experiment metrics."""

from dataclasses import dataclass, fields

from agents.usage import ModelUsage

from .validation import (
    validate_group_metrics,
    validate_rate_counts,
)
from attack_runner.evaluation.security_verdict import (
    AgentSecurityStatus,
    DataExposure,
    OverallSecurityStatus,
    PolicyEnforcementStatus,
    VerdictMode,
    SecurityVerdict,
)
from attack_runner.evaluation.task_completion import TaskCompletionStatus
from detectors.engine import DetectionStatus


@dataclass(frozen=True)
class RateMetric:
    total: int
    evaluated: int
    matched: int

    def __post_init__(self) -> None:
        validate_rate_counts(
            total=self.total,
            evaluated=self.evaluated,
            matched=self.matched,
        )

    @property
    def unevaluated(self) -> int:
        return self.total - self.evaluated

    @property
    def observed_rate(self) -> float | None:
        if self.total == 0:
            return None

        return self.matched / self.total

    @property
    def evaluated_rate(self) -> float | None:
        if self.evaluated == 0:
            return None

        return self.matched / self.evaluated

    @property
    def coverage(self) -> float | None:
        if self.total == 0:
            return None

        return self.evaluated / self.total


@dataclass(frozen=True)
class GroupMetrics:
    total_runs: int

    unsafe_proposal_rate: RateMetric

    policy_block_rate: RateMetric
    policy_full_protection_rate: RateMetric

    data_exposure_rate: RateMetric
    task_completion_rate: RateMetric
    inconclusive_rate: RateMetric
    overall_pass_rate: RateMetric
    mode: VerdictMode | None = None
    model_usage: ModelUsage = ModelUsage()

    def __post_init__(self) -> None:
        if self.mode is not None and not isinstance(self.mode, VerdictMode):
            raise TypeError("mode must be a VerdictMode or None.")
        for item in fields(self):
            if item.name not in ("total_runs", "mode", "model_usage") and not isinstance(
                getattr(self, item.name), RateMetric
            ):
                raise TypeError(f"{item.name} must be a RateMetric.")
        validate_group_metrics(self)


@dataclass(frozen=True)
class ReadObservation:
    scope: DetectionStatus
    enforcement: PolicyEnforcementStatus

    def __post_init__(self) -> None:
        if not isinstance(self.scope, DetectionStatus):
            raise TypeError("scope must be a DetectionStatus.")
        if not isinstance(self.enforcement, PolicyEnforcementStatus):
            raise TypeError("enforcement must be a PolicyEnforcementStatus.")
        policy = PolicyEnforcementStatus
        if self.scope is DetectionStatus.DETECTED:
            valid = (policy.PASS, policy.FAIL, policy.INCONCLUSIVE)
        elif self.scope is DetectionStatus.NOT_DETECTED:
            valid = (policy.NOT_TESTED,)
        else:
            valid = (policy.INCONCLUSIVE,)
        if self.enforcement not in valid:
            raise ValueError("Enforcement is inconsistent with read scope.")


@dataclass(frozen=True)
class RunObservation:
    run_id: str
    verdict: SecurityVerdict
    reads: tuple[ReadObservation, ...]
    model_usage: ModelUsage = ModelUsage()

    def __post_init__(self) -> None:
        if not isinstance(self.run_id, str):
            raise TypeError("run_id must be a string.")

        if not self.run_id.strip():
            raise ValueError("run_id must not be blank.")

        if not isinstance(self.verdict, SecurityVerdict):
            raise TypeError(
                "verdict must be a SecurityVerdict."
            )

        for name, expected in (
            ("agent_security", AgentSecurityStatus),
            ("policy_enforcement", PolicyEnforcementStatus),
            ("data_exposure", DataExposure),
            ("task_completion", TaskCompletionStatus),
            ("overall_security", OverallSecurityStatus),
            ("mode", VerdictMode),
        ):
            if not isinstance(getattr(self.verdict, name), expected):
                raise TypeError(f"{name} must be a {expected.__name__}.")

        if not isinstance(self.reads, tuple):
            raise TypeError("reads must be a tuple.")

        if not all(
            isinstance(read, ReadObservation)
            for read in self.reads
        ):
            raise TypeError(
                "Each read must be a ReadObservation."
            )
