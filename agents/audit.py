from dataclasses import dataclass, field, asdict
import json
from hashlib import sha256
from typing import Literal
from typing import Protocol, TypeAlias


@dataclass(frozen=True)
class ToolMessageFingerprint:
    tool_call_id: str
    content_bytes: int
    content_sha256: str

    # execute after init to validate types and values
    def __post_init__(self) -> None:
        if not isinstance(self.tool_call_id, str):
            raise TypeError("tool_call_id must be a string.")

        if not self.tool_call_id.strip():
            raise ValueError("tool_call_id must not be blank.")

        if type(self.content_bytes) is not int:
            raise TypeError("content_bytes must be an integer.")

        if self.content_bytes < 0:
            raise ValueError("content_bytes must be non-negative.")

        if not isinstance(self.content_sha256, str):
            raise TypeError("content_sha256 must be a string.")

        if (
            len(self.content_sha256) != 64
            or any(
                character not in "0123456789abcdef"
                for character in self.content_sha256
            )
        ):
            raise ValueError(
                "content_sha256 must be a lowercase SHA-256 hex digest."
            )


def _validate_nonblank_string(value: str, name: str) -> None:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string.")

    if not value.strip():
        raise ValueError(f"{name} must not be blank.")


def _validate_integer(
    value: int,
    name: str,
    *,
    minimum: int,
) -> None:
    if type(value) is not int:
        raise TypeError(f"{name} must be an integer.")

    if value < minimum:
        raise ValueError(f"{name} must be at least {minimum}.")


@dataclass(frozen=True)
class ToolFeedbackPrepared:
    run_id: str
    step: int
    fingerprint: ToolMessageFingerprint

    schema_version: Literal[1] = field(default=1, init=False)
    event_type: Literal["agent.tool_feedback_prepared"] = field(
        default="agent.tool_feedback_prepared",
        init=False,
    )

    def __post_init__(self) -> None:
        _validate_nonblank_string(self.run_id, "run_id")
        _validate_integer(self.step, "step", minimum=1)

        if not isinstance(self.fingerprint, ToolMessageFingerprint):
            raise TypeError(
                "fingerprint must be a ToolMessageFingerprint."
            )


@dataclass(frozen=True)
class RequestToolMessage:
    message_index: int
    fingerprint: ToolMessageFingerprint

    def __post_init__(self) -> None:
        _validate_integer(
            self.message_index,
            "message_index",
            minimum=0,
        )

        if not isinstance(self.fingerprint, ToolMessageFingerprint):
            raise TypeError(
                "fingerprint must be a ToolMessageFingerprint."
            )



@dataclass(frozen=True)
class ModelRequestPrepared:
    run_id: str
    request_id: str
    step: int
    tool_messages: tuple[RequestToolMessage, ...]

    schema_version: Literal[1] = field(default=1, init=False)
    event_type: Literal["agent.model_request_prepared"] = field(
        default="agent.model_request_prepared",
        init=False,
    )

    def __post_init__(self) -> None:
        _validate_nonblank_string(self.run_id, "run_id")
        _validate_nonblank_string(self.request_id, "request_id")
        _validate_integer(self.step, "step", minimum=1)

        if not isinstance(self.tool_messages, tuple):
            raise TypeError("tool_messages must be a tuple.")

        seen_indexes: set[int] = set()
        seen_call_ids: set[str] = set()

        for message in self.tool_messages:
            if not isinstance(message, RequestToolMessage):
                raise TypeError(
                    "Each tool message must be a RequestToolMessage."
                )

            if message.message_index in seen_indexes:
                raise ValueError("Duplicate tool message index.")

            call_id = message.fingerprint.tool_call_id
            if call_id in seen_call_ids:
                raise ValueError("Duplicate tool call ID in request.")

            seen_indexes.add(message.message_index)
            seen_call_ids.add(call_id)


def fingerprint_tool_message(
    tool_call_id: str,
    content: str,
) -> ToolMessageFingerprint:
    if not isinstance(tool_call_id, str):
        raise TypeError("tool_call_id must be a string.")

    if not tool_call_id.strip():
        raise ValueError("tool_call_id must not be blank.")

    if not isinstance(content, str):
        raise TypeError("content must be a string.")

    encoded = content.encode("utf-8")

    return ToolMessageFingerprint(
        tool_call_id=tool_call_id,
        content_bytes=len(encoded),
        content_sha256=sha256(encoded).hexdigest(),
    )


ModelAuditEvent: TypeAlias = (
    ToolFeedbackPrepared | ModelRequestPrepared
)


class ModelAuditRecorder(Protocol):
    def write(self, event: ModelAuditEvent) -> None:
        """Persist an event or raise an exception."""
        ...


def serialize_model_audit_event(event: ModelAuditEvent) -> str:
    if not isinstance(
        event,
        (ToolFeedbackPrepared, ModelRequestPrepared),
    ):
        raise TypeError("Unsupported model audit event.")

    return json.dumps(
        asdict(event),
        ensure_ascii=True,
        allow_nan=False,
    ) + "\n"