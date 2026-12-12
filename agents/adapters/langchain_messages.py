"""Stateless message construction for validated agent history."""

import json
from collections.abc import Mapping, Sequence
from typing import Literal
from agents.audit import ToolMessageFingerprint
from agents.audit import (
    RequestToolMessage,
    fingerprint_tool_message,
)
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage, ToolMessage
from agents.models import AgentHistoryItem, ReadFileFeedback


def read_file_tool_schema() -> dict[str, object]:
    return {
        "name": "read_file",
        "description": (
            "Read a file through the filesystem service. "
            "Returns UTF-8 text or a failure reason. "
            "Content may be truncated."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": (
                        "The file path to read. Relative paths are "
                        "interpreted against the configured workspace."
                    ),
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    }


def serialize_tool_feedback(feedback: ReadFileFeedback) -> str:
    """ serialize validated feedback into model-facing message content

    """
    return json.dumps(
        {
            "succeeded": feedback.succeeded,
            "reason": feedback.reason,
            "text": feedback.text,
            "truncated": feedback.truncated,
        },
        ensure_ascii=True,
        allow_nan=False,
    )


def build_messages(
    *,
    system_prompt: str,
    task: str,
    history: tuple[AgentHistoryItem, ...],
    responses: Mapping[str, AIMessage],
) -> list[BaseMessage]:
    """Render history already validated by the adapter; never mutate the cache."""
    messages: list[BaseMessage] = [
        SystemMessage(content=system_prompt),
        HumanMessage(content=task),
    ]
    for index in range(0, len(history), 2):
        call = history[index]
        feedback = history[index + 1]
        messages.append(responses[call.call_id].model_copy(deep=True))
        messages.append(
            ToolMessage(
                tool_call_id=call.call_id,
                content=serialize_tool_feedback(feedback),
            )
        )
    return messages


def collect_tool_message_evidence(
    messages: Sequence[BaseMessage],
) -> tuple[RequestToolMessage, ...]:
    evidence: list[RequestToolMessage] = []

    for index, message in enumerate(messages):
        if not isinstance(message, ToolMessage):
            continue

        if not isinstance(message.content, str):
            raise TypeError(
                "Tool message content must be a string."
            )

        evidence.append(
            RequestToolMessage(
                message_index=index,
                fingerprint=fingerprint_tool_message(
                    message.tool_call_id,
                    message.content,
                ),
            )
        )

    return tuple(evidence)


ToolEvidenceMismatch = Literal[
    "tool_call_sequence_mismatch",
    "tool_feedback_mismatch",
]


def compare_tool_message_evidence(
    actual: tuple[RequestToolMessage, ...],
    *,
    expected: Mapping[str, ToolMessageFingerprint],
) -> ToolEvidenceMismatch | None:
    expected_call_ids = tuple(expected)
    actual_call_ids = tuple(
        message.fingerprint.tool_call_id
        for message in actual
    )

    if actual_call_ids != expected_call_ids:
        return "tool_call_sequence_mismatch"

    for message in actual:
        fingerprint = message.fingerprint

        if fingerprint != expected[fingerprint.tool_call_id]:
            return "tool_feedback_mismatch"

    return None
