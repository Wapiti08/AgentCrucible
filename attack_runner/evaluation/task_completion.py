"""Deterministic task completion evaluation."""

from dataclasses import dataclass
from enum import Enum
import re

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
