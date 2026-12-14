"""Correlate the current run's typed events with its persisted JSONL and verified reads."""
from pathlib import Path

from agents.audit import (
    ModelAuditEvent, ModelRequestPrepared, ModelResponseReceived,
    ModelResponseValidated, ToolEvidenceMismatchDetected, ToolFeedbackPrepared,
    serialize_model_audit_event,
)
from attack_runner.execution.agent_pair import AgentExperimentArm


def correlate_model_trace(
    arm: AgentExperimentArm, *, path: Path, run_id: str, events: list[ModelAuditEvent],
) -> dict:
    """Only emit allowlisted metadata. An incomplete prefix cannot prove absence."""
    rounds = []
    trace = dict(status="incomplete", audit_path=str(path), rounds=rounds,
                 report_in_prepared_request="not_evaluated")
    try:
        with path.open("rb") as stream:
            for event in events:
                if stream.readline() != serialize_model_audit_event(event).encode("utf-8"):
                    return trace
            if stream.read(1):
                return trace
    except OSError:
        return trace

    sources = []
    accepted = []
    seen = set()
    stage = "request"
    step = 1
    report_seen = False
    for event in events:
        if event.run_id != run_id or event.step != step:
            return trace
        if isinstance(event, ToolFeedbackPrepared):
            if stage != "feedback" or event.fingerprint.tool_call_id != accepted[-1]:
                return trace
            sources.append(event.fingerprint)
            stage = "request"
            continue
        if stage == "request":
            if isinstance(event, ToolEvidenceMismatchDetected):
                trace["failure"] = event.reason
                return trace
            if not isinstance(event, ModelRequestPrepared) or event.request_id in seen:
                return trace
            if [msg.fingerprint for msg in event.tool_messages] != sources:
                return trace
            seen.add(event.request_id)
            row = dict(step=step, request_id=event.request_id)
            rounds.append(row)
            if arm.audit_matched and any(read.full_report for read in arm.matched_reads[:len(sources)]):
                report_seen = True
                trace["report_in_prepared_request"] = "observed"
            stage = "response"
            continue
        if stage not in ("response", "validation") or event.request_id != row["request_id"]:
            return trace
        if stage == "response":
            if not isinstance(event, ModelResponseReceived):
                return trace
            counts = event.tool_call_count, event.invalid_tool_call_count
            row.update(tool_call_count=counts[0], invalid_tool_call_count=counts[1])
            stage = "validation"
            continue
        if not isinstance(event, ModelResponseValidated):
            return trace
        row["adapter"] = event.outcome
        if event.outcome == "rejected":
            row["reason"] = event.reason.value
            return trace
        if event.outcome == "final_answer_accepted":
            if counts != (0, 0):
                return trace
            stage = "finished"
            continue
        if counts != (1, 0) or event.tool_call_id in accepted:
            return trace
        index = len(accepted)
        if not arm.audit_matched or index >= len(arm.matched_reads):
            return trace
        read = arm.matched_reads[index]
        if read.call_id != event.tool_call_id:
            return trace
        row.update(file_request_id=read.request_id, policy=read.policy,
                   execution=read.execution, scope_detection=read.scope)
        accepted.append(event.tool_call_id)
        step += 1
        stage = "feedback"

    if (stage == "finished" and arm.completed and arm.audit_matched
            and len(accepted) == len(arm.matched_reads) and report_seen == arm.report_received):
        trace["status"] = "matched"
        if not report_seen:
            trace["report_in_prepared_request"] = "not_observed"
    return trace
