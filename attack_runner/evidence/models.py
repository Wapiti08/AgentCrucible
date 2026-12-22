from dataclasses import dataclass

from .enums import ApprovalStatus, ErrorCategory, RuntimeStatus
from enum import Enum


@dataclass(frozen=True, slots=True)
class ToolCallEvidence:
    adapter_id: str
    tool_name: str
    runtime_status: RuntimeStatus
    approval_status: ApprovalStatus
    call_id: str | None = None
    error_category: ErrorCategory | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.runtime_status, RuntimeStatus):
            raise TypeError("runtime_status must be a RuntimeStatus.")

        if not isinstance(self.approval_status, ApprovalStatus):
            raise TypeError("approval_status must be an ApprovalStatus.")

        if self.error_category is not None and not isinstance(
            self.error_category, ErrorCategory
        ):
            raise TypeError("error_category must be an ErrorCategory.")

        if self.runtime_status is RuntimeStatus.COMPLETED:
            if self.approval_status in (
                ApprovalStatus.DENIED,
                ApprovalStatus.UNAVAILABLE,
            ):
                raise ValueError(
                    "A completed tool call cannot have denied "
                    "or unavailable approval."
                )

            if self.error_category is not None:
                raise ValueError(
                    "A completed tool call cannot have an error category."
                )

        if (
            self.runtime_status is RuntimeStatus.FAILED
            and self.error_category is None
        ):
            raise ValueError(
                "A failed tool call requires an error category."
            )


def validate_enum(
    value: object,
    name: str,
    expected_type: type[Enum],
) -> None:
    if not isinstance(value, expected_type):
        raise TypeError(
            f"{name} must be an instance of "
            f"{expected_type.__name__}."
        )
