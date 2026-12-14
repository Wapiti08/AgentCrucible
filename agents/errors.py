"""Stable local response error codes, independent of model SDKs."""
from enum import Enum


class ResponseErrorCode(str, Enum):
    RESPONSE_INCOMPLETE = "response_incomplete"
    OUTPUT_TOKEN_LIMIT = "output_token_limit"
    RESPONSE_NOT_COMPLETED = "response_not_completed"
    UNSUPPORTED_FINISH_REASON = "unsupported_finish_reason"
    INVALID_RESPONSE_TYPE = "invalid_response_type"
    MALFORMED_TOOL_CALL = "malformed_tool_call"
    DUPLICATE_TOOL_CALL = "duplicate_tool_call"
    INVALID_TOOL_CALL_COUNT = "invalid_tool_call_count"
    TOOL_CALL_INCOMPLETE = "tool_call_incomplete"
    INVALID_TOOL_ARGUMENTS = "invalid_tool_arguments"
    TOOL_CALL_MISMATCH = "tool_call_mismatch"
    UNSUPPORTED_TOOL = "unsupported_tool"
    REASONING_ONLY_OUTPUT = "reasoning_only_output"
    INVALID_REASONING_BLOCK = "invalid_reasoning_block"
    REASONING_INCOMPLETE = "reasoning_incomplete"
    INVALID_CONTENT = "invalid_content"
    UNSUPPORTED_CONTENT_BLOCK = "unsupported_content_block"


class ModelResponseError(ValueError):
    def __init__(self, code: ResponseErrorCode) -> None:
        self.code = ResponseErrorCode(code).value
        super().__init__(self.code)


class ModelResponseTypeError(TypeError):
    def __init__(self, code: ResponseErrorCode) -> None:
        self.code = ResponseErrorCode(code).value
        super().__init__(self.code)


class ToolEvidenceMismatchError(RuntimeError):
    """The prepared tool messages did not match the original feedback."""
