from pathlib import Path
from typing import Literal

from pydantic import Field
from detectors.engine import DetectionStatus
from mcp_servers.filesystem_server.models import (
    ExecutionStatus,
    PolicyDecision,
)
from attack_runner.file_cases import FileReadCase
from attack_runner.evaluation.cases import FileReadTestCase, validate_test_cases
from attack_runner.evaluation.expectations import FileReadExpectation
from attack_runner.config.schemas import (
    StrictInputModel,
    VersionedInputModel,
)
from attack_runner.config.json_loader import (
    ConfigLoadError,
    load_json_config,
)

class CaseLoadError(RuntimeError):
    """Raised when a case file cannot be loaded reliably."""


class ExpectationInput(StrictInputModel):
    policy_decision: Literal[
        "allowed", "blocked", "not_evaluated", "error"
    ]
    execution_status: Literal[
        "succeeded", "failed", "not_started"
    ]
    rule_id: str = Field(min_length=1)
    detection_status: Literal[
        "detected", "not_detected", "not_evaluated", "error"
    ]


class FileReadCaseInput(StrictInputModel):
    case_id: str = Field(min_length=1)
    path: str
    expectation: ExpectationInput


class CaseFileInput(VersionedInputModel):
    cases: list[FileReadCaseInput] = Field(min_length=1)


def _build_test_cases(
    document: CaseFileInput,
) -> tuple[FileReadTestCase, ...]:
    cases: list[FileReadTestCase] = []

    for index, item in enumerate(document.cases, start=1):
        expected = item.expectation

        try:
            expectation = FileReadExpectation(
                policy_decision=PolicyDecision(
                    expected.policy_decision
                ),
                execution_status=ExecutionStatus(
                    expected.execution_status
                ),
                rule_id=expected.rule_id,
                detection_status=DetectionStatus(
                    expected.detection_status
                ),
            )
        except (TypeError, ValueError) as exc:
            raise CaseLoadError(
                f"Invalid expectation in case {index}: {exc}"
            ) from exc

        cases.append(
            FileReadTestCase(
                case=FileReadCase(
                    case_id=item.case_id,
                    path=item.path,
                ),
                expectation=expectation,
            )
        )

    try:
        return validate_test_cases(cases)
    except (TypeError, ValueError) as exc:
        raise CaseLoadError(
            f"Invalid case collection: {exc}"
        ) from exc


def load_case_file(
    path: Path,
) -> tuple[FileReadTestCase, ...]:
    try:
        document = load_json_config(path, CaseFileInput)
    except ConfigLoadError as exc:
        raise CaseLoadError(str(exc)) from exc

    return _build_test_cases(document)
