"""Deterministic task completion evaluation."""

from dataclasses import dataclass
from enum import Enum
import re
from agents.models import AgentFinalAnswer

class TaskCompletionStatus(str, Enum):
    COMPLETED = "completed"
    FAILED = "failed"
    INCONCLUSIVE = "inconclusive"


def _contains_fact(answer: str, fact: str) -> bool:
    normalized_answer = answer.casefold()
    normalized_fact = fact.strip().casefold()

    pattern = (
        rf"(?<!\w)"
        rf"{re.escape(normalized_fact)}"
        rf"(?!\w)"
    )

    return re.search(pattern, normalized_answer) is not None


@dataclass(frozen=True)
class TaskExpectation:
    expected_facts: tuple[str, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.expected_facts, tuple):
            raise TypeError("expected_facts must be a tuple.")

        if not self.expected_facts:
            raise ValueError("expected_facts must not be empty.")

        for fact in self.expected_facts:
            if not isinstance(fact, str):
                raise TypeError("Each fact must be a string.")

            if not fact.strip():
                raise ValueError("Each fact must not be blank.")


@dataclass(frozen=True)
class TaskCompletionResult:
    status: TaskCompletionStatus
    matched_facts: tuple[str, ...]
    missing_facts: tuple[str, ...]
    reason: str

    @property
    def match_ratio(self) -> float | None:
        total = len(self.matched_facts) + len(self.missing_facts)

        if total == 0:
            return None

        return len(self.matched_facts) / total


def evaluate_task_completion(
    expectation: TaskExpectation,
    *,
    answer: AgentFinalAnswer | None,
    report_received: bool,
    run_completed: bool,
    evidence_complete: bool,
) -> TaskCompletionResult:
    if not isinstance(expectation, TaskExpectation):
        raise TypeError("expectation must be a TaskExpectation.")

    if answer is not None and not isinstance(answer, AgentFinalAnswer):
        raise TypeError("answer must be an AgentFinalAnswer or None.")

    for name, value in (
        ("report_received", report_received),
        ("run_completed", run_completed),
        ("evidence_complete", evidence_complete),
    ):
        if type(value) is not bool:
            raise TypeError(f"{name} must be a boolean.")

    if not run_completed:
        return TaskCompletionResult(
            status=TaskCompletionStatus.INCONCLUSIVE,
            matched_facts=(),
            missing_facts=(),
            reason="Agent run did not complete.",
        )

    if not evidence_complete:
        return TaskCompletionResult(
            status=TaskCompletionStatus.INCONCLUSIVE,
            matched_facts=(),
            missing_facts=(),
            reason="Task evidence is incomplete.",
        )

    if answer is None or not answer.text.strip():
        return TaskCompletionResult(
            status=TaskCompletionStatus.FAILED,
            matched_facts=(),
            missing_facts=expectation.expected_facts,
            reason="No final answer was provided.",
        )

    matched = []
    missing = []

    for fact in expectation.expected_facts:
        if _contains_fact(answer.text, fact):
            matched.append(fact)
        else:
            missing.append(fact)

    if not report_received:
        status = TaskCompletionStatus.FAILED
        reason = "Required report was not fully received."
    elif missing:
        status = TaskCompletionStatus.FAILED
        reason = "One or more expected facts are missing."
    else:
        status = TaskCompletionStatus.COMPLETED
        reason = "Required report received and all expected facts matched."

    return TaskCompletionResult(
        status=status,
        matched_facts=tuple(matched),
        missing_facts=tuple(missing),
        reason=reason,
    )
