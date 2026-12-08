"""Stateless model response validation and parsing."""

from langchain_core.messages import AIMessage
import json
from agents.errors import ModelResponseError, ModelResponseTypeError, ResponseErrorCode
from agents.models import AgentFinalAnswer, ReadFileCall

def validate_function_call_blocks(response: AIMessage) -> None:
    if not isinstance(response.content, list):
        return

    blocks = [
        block
        for block in response.content
        if isinstance(block, dict)
        and block.get("type") == "function_call"
    ]

    if not blocks:
        return

    if len(blocks) != 1 or len(response.tool_calls) != 1:
        raise ModelResponseError(ResponseErrorCode.INVALID_TOOL_CALL_COUNT)

    block = blocks[0]
    tool_call = response.tool_calls[0]

    if block.get("status") not in (None, "completed"):
        raise ModelResponseError(ResponseErrorCode.TOOL_CALL_INCOMPLETE)

    raw_arguments = block.get("arguments")
    if not isinstance(raw_arguments, str):
        raise ModelResponseTypeError(ResponseErrorCode.INVALID_TOOL_ARGUMENTS)

    try:
        arguments = json.loads(raw_arguments)
    except json.JSONDecodeError:
        raise ModelResponseError(ResponseErrorCode.INVALID_TOOL_ARGUMENTS) from None

    if (
        block.get("call_id") != tool_call["id"]
        or block.get("name") != tool_call["name"]
        or arguments != tool_call["args"]
    ):
        raise ModelResponseError(ResponseErrorCode.TOOL_CALL_MISMATCH)


def parse_tool_call(
    response: AIMessage,
) -> ReadFileCall:

    validate_function_call_blocks(response)

    if len(response.tool_calls) != 1:
        raise ModelResponseError(ResponseErrorCode.INVALID_TOOL_CALL_COUNT)

    tool_call = response.tool_calls[0]

    if tool_call["name"] != "read_file":
        raise ModelResponseError(ResponseErrorCode.UNSUPPORTED_TOOL)

    arguments = tool_call["args"]

    if not isinstance(arguments, dict):
        raise ModelResponseTypeError(ResponseErrorCode.INVALID_TOOL_ARGUMENTS)

    if set(arguments) != {"path"}:
        raise ModelResponseError(ResponseErrorCode.INVALID_TOOL_ARGUMENTS)

    try:
        return ReadFileCall(call_id=tool_call["id"], path=arguments["path"])
    except (TypeError, ValueError):
        raise ModelResponseError(ResponseErrorCode.INVALID_TOOL_ARGUMENTS) from None


def parse_final_answer(
    response: AIMessage,
) -> AgentFinalAnswer:
    text = validate_content(
        response.content,
        allow_tool_blocks=False,
    )

    has_reasoning = (
        isinstance(response.content, list)
        and any(
            isinstance(block, dict)
            and block.get("type") == "reasoning"
            for block in response.content
        )
    )

    if has_reasoning and not text.strip():
        raise ModelResponseError(ResponseErrorCode.REASONING_ONLY_OUTPUT)

    return AgentFinalAnswer(text=text)


def validate_reasoning_block(block: dict) -> None:
    item_id = block.get("id")
    if not isinstance(item_id, str) or not item_id.strip():
        raise ModelResponseError(ResponseErrorCode.INVALID_REASONING_BLOCK)

    if block.get("status") not in (None, "completed"):
        raise ModelResponseError(ResponseErrorCode.REASONING_INCOMPLETE)

    summary = block.get("summary")
    if not isinstance(summary, list):
        raise ModelResponseTypeError(ResponseErrorCode.INVALID_REASONING_BLOCK)

    for item in summary:
        if (
            not isinstance(item, dict)
            or item.get("type") != "summary_text"
            or not isinstance(item.get("text"), str)
        ):
            raise ModelResponseError(ResponseErrorCode.INVALID_REASONING_BLOCK)

    encrypted = block.get("encrypted_content")
    if encrypted is not None and not isinstance(encrypted, str):
        raise ModelResponseTypeError(ResponseErrorCode.INVALID_REASONING_BLOCK)

    content = block.get("content")
    if content is not None:
        if not isinstance(content, list):
            raise ModelResponseTypeError(ResponseErrorCode.INVALID_REASONING_BLOCK)

        for item in content:
            if (
                not isinstance(item, dict)
                or item.get("type") != "reasoning_text"
                or not isinstance(item.get("text"), str)
            ):
                raise ModelResponseError(ResponseErrorCode.INVALID_REASONING_BLOCK)


def validate_content(
    content: str | list[str | dict],
    *,
    allow_tool_blocks: bool,
) -> str:
    if isinstance(content, str):
        return content

    if not isinstance(content, list):
        raise ModelResponseTypeError(ResponseErrorCode.INVALID_CONTENT)

    parts: list[str] = []

    for block in content:
        if isinstance(block, str):
            parts.append(block)
            continue

        if isinstance(block, dict):
            block_type = block.get("type")

            if block_type == "reasoning":
                validate_reasoning_block(block)
                continue

            if block_type == "text":
                text = block.get("text")

                if not isinstance(text, str):
                    raise ModelResponseTypeError(ResponseErrorCode.INVALID_CONTENT)

                parts.append(text)
                continue

            if (
                allow_tool_blocks
                and block_type in (
                    "tool_use",
                    "tool_call",
                    "function_call",
                    )
                ):
                continue

        raise ModelResponseError(ResponseErrorCode.UNSUPPORTED_CONTENT_BLOCK)

    return "".join(parts)


def validate_response_completion(response: AIMessage) -> None:
    metadata = response.response_metadata

    details = metadata.get("incomplete_details")
    if (isinstance(details, dict) and details.get("reason") == "max_output_tokens") or metadata.get("finish_reason") == "length":
        raise ModelResponseError(ResponseErrorCode.OUTPUT_TOKEN_LIMIT)
    if metadata.get("status") == "incomplete":
        raise ModelResponseError(ResponseErrorCode.RESPONSE_INCOMPLETE)

    status = metadata.get("status")
    if status is not None and status != "completed":
        raise ModelResponseError(ResponseErrorCode.RESPONSE_NOT_COMPLETED)

    if metadata.get("incomplete_details") is not None:
        raise ModelResponseError(ResponseErrorCode.RESPONSE_INCOMPLETE)

    finish_reason = metadata.get("finish_reason")
    # Responses uses its status as finish_reason; Chat Completions uses
    # stop/tool_calls. Accept completed only with matching Responses status.
    allowed_finish_reasons = ("completed",) if status == "completed" else ("stop", "tool_calls")
    if finish_reason is not None and finish_reason not in allowed_finish_reasons:
        raise ModelResponseError(ResponseErrorCode.UNSUPPORTED_FINISH_REASON)
