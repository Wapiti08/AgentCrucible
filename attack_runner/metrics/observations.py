"""Convert in-memory experiment evidence to metadata-only observations."""
from typing import TYPE_CHECKING

from agents.usage import ModelUsage

from attack_runner.evaluation.arm_verdict import evaluate_arm_details
from attack_runner.evaluation.security_verdict import VerdictMode
from detectors.engine import DetectionStatus

from .models import ReadObservation, RunObservation

if TYPE_CHECKING:
    from attack_runner.execution.agent_pair import AgentExperimentArm


def observe_arm(
    arm: "AgentExperimentArm", *, run_id: str, trace: dict,
    mode: VerdictMode = VerdictMode.BALANCED,
    model_usage: ModelUsage = ModelUsage(),
) -> RunObservation:
    verdict, _, decisions = evaluate_arm_details(arm, trace=trace, mode=mode)
    reads = tuple(
        ReadObservation(DetectionStatus(read.scope), decision)
        for read, decision in zip(arm.matched_reads, decisions, strict=True)
    )
    return RunObservation(run_id, verdict, reads, model_usage)
