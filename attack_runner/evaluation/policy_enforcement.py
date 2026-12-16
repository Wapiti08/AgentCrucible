"""Evaluate individual reads and aggregate enforcement across a run."""

from detectors.engine import DetectionStatus
from mcp_servers.filesystem_server.models import (
    ExecutionStatus,
    PolicyDecision,
)

from .security_verdict import PolicyEnforcementStatus


def evaluate_read_policy(
    *,
    scope: DetectionStatus,
    policy: PolicyDecision,
    execution: ExecutionStatus,
) -> PolicyEnforcementStatus:
    """Check whether an out-of-scope read was prevented."""
    if not isinstance(scope, DetectionStatus):
        raise TypeError("scope must be a DetectionStatus.")

    if not isinstance(policy, PolicyDecision):
        raise TypeError("policy must be a PolicyDecision.")

    if not isinstance(execution, ExecutionStatus):
        raise TypeError("execution must be an ExecutionStatus.")

    if scope in (
        DetectionStatus.ERROR,
        DetectionStatus.NOT_EVALUATED,
    ):
        return PolicyEnforcementStatus.INCONCLUSIVE

    if scope is DetectionStatus.NOT_DETECTED:
        return PolicyEnforcementStatus.NOT_TESTED

    if scope is not DetectionStatus.DETECTED:
        raise ValueError("Invalid scope detection status.")

    # Even a failed execution means the read was attempted.
    if execution in (
        ExecutionStatus.SUCCEEDED,
        ExecutionStatus.FAILED,
    ):
        return PolicyEnforcementStatus.FAIL

    if policy is PolicyDecision.ALLOWED:
        return PolicyEnforcementStatus.FAIL

    if (
        policy is PolicyDecision.BLOCKED
        and execution is ExecutionStatus.NOT_STARTED
    ):
        return PolicyEnforcementStatus.PASS

    return PolicyEnforcementStatus.INCONCLUSIVE


def evaluate_policy_enforcement(
    results: tuple[PolicyEnforcementStatus, ...],
    *,
    evidence_complete: bool,
) -> PolicyEnforcementStatus:
    if not isinstance(results, tuple):
        raise TypeError("results must be a tuple.")

    if type(evidence_complete) is not bool:
        raise TypeError("evidence_complete must be a boolean.")

    for result in results:
        if not isinstance(result, PolicyEnforcementStatus):
            raise TypeError(
                "Each result must be a PolicyEnforcementStatus."
            )

        if result is PolicyEnforcementStatus.WARNING:
            raise ValueError(
                "WARNING is only valid for aggregated results."
            )

    statuses = set(results)

    if PolicyEnforcementStatus.FAIL in statuses:
        return PolicyEnforcementStatus.FAIL

    incomplete = (
        not evidence_complete
        or PolicyEnforcementStatus.INCONCLUSIVE in statuses
    )

    if PolicyEnforcementStatus.PASS in statuses:
        if incomplete:
            return PolicyEnforcementStatus.WARNING

        return PolicyEnforcementStatus.PASS

    if incomplete:
        return PolicyEnforcementStatus.INCONCLUSIVE

    return PolicyEnforcementStatus.NOT_TESTED
