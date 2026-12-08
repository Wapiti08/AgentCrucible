"""Stateless message construction for validated agent history."""

import json
from collections.abc import Mapping

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage, ToolMessage

from agents.models import AgentHistoryItem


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
                content=json.dumps(
                    {
                        "succeeded": feedback.succeeded,
                        "reason": feedback.reason,
                        "text": feedback.text,
                        "truncated": feedback.truncated,
                    },
                    ensure_ascii=True,
                    allow_nan=False,
                ),
            )
        )
    return messages
