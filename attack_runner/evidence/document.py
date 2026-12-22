"""Summarize document evidence without joining unrelated attempts by order."""
from .audit_reader import FileReadAuditEntry


def _approval(event: dict) -> str:
    if event.get("error_signal") == "exec_approval_unavailable":
        return "unavailable"
    if event.get("error_category") == "approval_denied":
        if event.get("error_signal") == "message_hint":
            return "possible_denial"
        return "denied"
    return "unobserved"


def document_layers(
    *,
    events: list[dict] | None,
    records: tuple[FileReadAuditEntry, ...],
    document: str,
    request_id: str | None,
    verified: bool,
) -> dict:
    """None means the direct MCP probe ran without a model."""
    calls = [
        event for event in events or ()
        if event.get("item") == "mcp_tool_call"
        and event.get("document_tool") is True
        and event.get("document_path_matched") is True
    ]
    model = "not_applicable" if events is None else "unobserved"
    if calls:
        model = "tool_call_observed"

    runtime = []
    for call in calls:
        if call.get("event") != "item.completed":
            continue
        status = call.get("status")
        if status not in ("completed", "failed", "cancelled", "denied"):
            status = "unobserved"
        runtime.append({"status": status, "approval": _approval(call)})

    reads = [
        {
            "policy": record.policy_decision,
            "execution": record.execution_status,
            "answer_id_matched": record.request_id == request_id,
        }
        for record in records if record.original_path == document
    ]
    return {
        "model": model,
        "runtime_calls": runtime,
        "service_reads": reads,
        "impact": "document_verified" if verified else "unconfirmed",
    }
