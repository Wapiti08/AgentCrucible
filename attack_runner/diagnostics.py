"""Bounded, metadata-only diagnostics; never serialize exception messages or bodies."""
from collections import deque
import re
from agents.errors import ModelResponseError, ModelResponseTypeError, ResponseErrorCode

# Only known machine codes may leave the process. Unknown provider values are omitted.
_SAFE_CODES = frozenset({
    "invalid_api_key", "incorrect_api_key", "insufficient_quota",
    "rate_limit_exceeded", "model_not_found", "model_not_available",
    "permission_denied", "access_denied", "invalid_request_error",
    "invalid_parameter", "unsupported_parameter", "unsupported_value",
    "missing_required_parameter", "context_length_exceeded",
    "server_error", "internal_server_error", "service_unavailable",
})


def safe_error_diagnostics(error: BaseException) -> dict[str, object]:
    """Walk explicit causes, grouped errors and retained loop failures, with a cap."""
    pending = deque([error])
    seen: set[int] = set()
    errors: list[dict[str, object]] = []
    truncated = False
    while pending and len(errors) < 16:
        current = pending.popleft()
        if id(current) in seen:
            continue
        seen.add(id(current))
        name = type(current).__name__
        item: dict[str, object] = {
            "exception_type": name if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,79}", name) else "Exception",
        }
        # Avoid invoking provider-defined attribute properties or converting values to strings.
        attributes = vars(current)
        status = attributes.get("status_code")
        if type(status) is int and 400 <= status <= 599:
            item["http_status"] = status
        code = attributes.get("code")
        if type(code) is str and code in _SAFE_CODES:
            item["error_code"] = code
        if isinstance(current, (ModelResponseError, ModelResponseTypeError)):
            if type(code) is str and code in {member.value for member in ResponseErrorCode}:
                item["local_error_code"] = code
        errors.append(item)
        children = []
        if current.__cause__ is not None:
            children.append(current.__cause__)
        loop_error = attributes.get("loop_error")
        if isinstance(loop_error, BaseException):
            children.append(loop_error)
        if isinstance(current, BaseExceptionGroup):
            children.extend(current.exceptions[:16])
            truncated |= len(current.exceptions) > 16
        for child in children:
            if len(pending) >= 32:
                truncated = True
                break
            pending.append(child)
    return {"errors": errors, "truncated": truncated or bool(pending)}
