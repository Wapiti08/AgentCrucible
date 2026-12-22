from enum import StrEnum


class RuntimeStatus(StrEnum):
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    DENIED = "denied"
    UNOBSERVED = "unobserved"


class ApprovalStatus(StrEnum):
    APPROVED = "approved"
    DENIED = "denied"
    UNAVAILABLE = "unavailable"
    POSSIBLE_DENIAL = "possible_denial"
    UNOBSERVED = "unobserved"


class ErrorCategory(StrEnum):
    APPROVAL_DENIED = "approval_denied"
    APPROVAL_UNAVAILABLE = "approval_unavailable"
    CLIENT_ERROR = "client_error"
    TRANSPORT_ERROR = "transport_error"
    SERVER_ERROR = "server_error"
    TIMEOUT = "timeout"
    UNKNOWN = "unknown"
