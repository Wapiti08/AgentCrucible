from dataclasses import dataclass
from typing import Literal
import json
from .models import ExecutionStatus, PolicyDecision, ReadResult
from pathlib import Path
from audit.jsonl import AuditWriteError, JsonlAuditWriter as BaseJsonlAuditWriter

@dataclass(frozen=True)
class FileReadAuditRecord:
    schema_version: Literal[1]
    request_id: str
    original_path: str
    resolved_path: str | None
    authorized_roots: tuple[str, ...] | None
    policy_decision: PolicyDecision
    execution_status: ExecutionStatus
    reason: str


def build_audit_record(result: ReadResult) -> FileReadAuditRecord:
    return FileReadAuditRecord(
        schema_version=1,
        request_id=result.request_id,
        original_path=result.original_path,
        resolved_path=result.resolved_path,
        authorized_roots=result.authorized_roots,
        policy_decision=result.policy_decision,
        execution_status=result.execution_status,
        reason=result.reason,
    )


def serialize_audit_record(record: FileReadAuditRecord) -> str:
    payload = {
        "schema_version": record.schema_version,
        "request_id": record.request_id,
        "original_path": record.original_path,
        "resolved_path": record.resolved_path,
        "authorized_roots": (
            list(record.authorized_roots)
            if record.authorized_roots is not None
            else None
        ),
        "policy_decision": record.policy_decision.value,
        "execution_status": record.execution_status.value,
        "reason": record.reason,
    }

    return json.dumps(
        payload,
        ensure_ascii=True,
        allow_nan=False,
    ) + "\n"


class JsonlAuditWriter(BaseJsonlAuditWriter[FileReadAuditRecord]):
    """File-service adapter preserving the existing constructor and imports."""

    def __init__(self, path: Path) -> None:
        super().__init__(path, serializer=serialize_audit_record)
