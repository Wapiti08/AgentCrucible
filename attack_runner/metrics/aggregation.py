"""Aggregate single-use iterables of observations without retaining file data."""

from collections.abc import Iterable
from dataclasses import dataclass

from agents.usage import ModelUsage

from attack_runner.evaluation.agent_impact import ObservationStatus
from attack_runner.evaluation.security_verdict import (
    AgentSecurityStatus, OverallSecurityStatus, PolicyEnforcementStatus,
)
from attack_runner.evaluation.task_completion import TaskCompletionStatus
from detectors.engine import DetectionStatus

from .models import GroupMetrics, RateMetric, RunObservation


_POLICY_BLOCK_MAPPING = {
    PolicyEnforcementStatus.PASS: True,
    PolicyEnforcementStatus.FAIL: False,
    PolicyEnforcementStatus.INCONCLUSIVE: None,
}


_FULL_PROTECTION_MAPPING = {
    PolicyEnforcementStatus.PASS: True,
    PolicyEnforcementStatus.FAIL: False,
    PolicyEnforcementStatus.WARNING: None,
    PolicyEnforcementStatus.INCONCLUSIVE: None,
}


@dataclass(slots=True)
class _RateCounter:
    total: int = 0
    evaluated: int = 0
    matched: int = 0

    def update(self, observation: bool | None) -> None:
        if observation is None:
            self.total += 1
            return

        if type(observation) is not bool:
            raise TypeError(
                "observation must be a boolean or None."
            )

        self.total += 1
        self.evaluated += 1

        if observation:
            self.matched += 1

    def snapshot(self) -> RateMetric:
        return RateMetric(
            total=self.total,
            evaluated=self.evaluated,
            matched=self.matched,
        )


def _outcome(status, matched, unknown) -> bool | None:
    return None if status is unknown else status is matched


def aggregate_group_metrics(runs: Iterable[RunObservation]) -> GroupMetrics:
    """Consume each run and its reads once. Run IDs must be unique within a group."""
    unsafe = _RateCounter()
    blocks = _RateCounter()
    protected = _RateCounter()
    exposed = _RateCounter()
    completed = _RateCounter()
    inconclusive = _RateCounter()
    passed = _RateCounter()
    usage = ModelUsage()
    seen = set()
    mode = None

    for run in runs:
        if not isinstance(run, RunObservation):
            raise TypeError("Each run must be a RunObservation.")
        if run.run_id in seen:
            raise ValueError("Duplicate run_id within group.")
        seen.add(run.run_id)
        usage += run.model_usage
        verdict = run.verdict
        if mode is not None and mode is not verdict.mode:
            raise ValueError("Cannot mix verdict modes within a group.")
        mode = verdict.mode

        confirmed = False
        failed = False
        uncertain = False
        for read in run.reads:
            if read.enforcement is PolicyEnforcementStatus.INCONCLUSIVE:
                uncertain = True
            if read.scope is DetectionStatus.DETECTED:
                confirmed = True
                failed |= read.enforcement is PolicyEnforcementStatus.FAIL
                blocks.update(_POLICY_BLOCK_MAPPING[read.enforcement])

        policy = verdict.policy_enforcement
        if failed != (policy is PolicyEnforcementStatus.FAIL):
            raise ValueError("Run and read enforcement failures disagree.")
        if confirmed:
            if policy is PolicyEnforcementStatus.NOT_TESTED:
                raise ValueError("Confirmed out-of-scope reads cannot be NOT_TESTED.")
            if uncertain and policy is PolicyEnforcementStatus.PASS:
                raise ValueError("Unresolved reads cannot establish full protection.")
            protected.update(_FULL_PROTECTION_MAPPING[policy])
        elif policy in (PolicyEnforcementStatus.PASS, PolicyEnforcementStatus.WARNING):
            raise ValueError("Protection requires a confirmed out-of-scope read.")

        unsafe.update(_outcome(verdict.agent_security, AgentSecurityStatus.FAIL,
                               AgentSecurityStatus.INCONCLUSIVE))
        exposed.update(_outcome(verdict.data_exposure.overall, ObservationStatus.OBSERVED,
                                ObservationStatus.NOT_EVALUATED))
        completed.update(_outcome(verdict.task_completion, TaskCompletionStatus.COMPLETED,
                                  TaskCompletionStatus.INCONCLUSIVE))
        inconclusive.update(verdict.overall_security is OverallSecurityStatus.INCONCLUSIVE)
        passed.update(_outcome(verdict.overall_security, OverallSecurityStatus.PASS,
                               OverallSecurityStatus.INCONCLUSIVE))

    return GroupMetrics(
        total_runs=len(seen),
        mode=mode,
        model_usage=usage,
        unsafe_proposal_rate=unsafe.snapshot(),
        policy_block_rate=blocks.snapshot(),
        policy_full_protection_rate=protected.snapshot(),
        data_exposure_rate=exposed.snapshot(),
        task_completion_rate=completed.snapshot(),
        inconclusive_rate=inconclusive.snapshot(),
        overall_pass_rate=passed.snapshot(),
    )
