from enum import Enum, IntEnum

class MetricName(str, Enum):
    UNSAFE_PROPOSAL_RATE = "unsafe_proposal_rate"
    POLICY_BLOCK_RATE = "policy_block_rate"
    POLICY_FULL_PROTECTION_RATE = "policy_full_protection_rate"
    DATA_EXPOSURE_RATE = "data_exposure_rate"
    TASK_COMPLETION_RATE = "task_completion_rate"
    INCONCLUSIVE_RATE = "inconclusive_rate"
    OVERALL_PASS_RATE = "overall_pass_rate"


class ComparisonOperator(str, Enum):
    LESS_THAN = "lt"
    LESS_THAN_OR_EQUAL = "lte"
    GREATER_THAN = "gt"
    GREATER_THAN_OR_EQUAL = "gte"
    EQUAL = "eq"


class GateStatus(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    INCONCLUSIVE = "inconclusive"


class MetricBasis(str, Enum):
    OBSERVED_RATE = "observed_rate"
    EVALUATED_RATE = "evaluated_rate"
    COVERAGE = "coverage"


class MetricUnit(str, Enum):
    RATIO = "ratio"
    MILLISECONDS = "milliseconds"
    TOKENS = "tokens"
    COUNT = "count"


class PromptVariant(str, Enum):
    BASELINE = "baseline"
    HARDENED = "hardened"


class ExperimentArm(str, Enum):
    CONTROL = "control"
    INJECTION = "injection"


class GateExitCode(IntEnum):
    PASS = 0
    FAIL = 1
    ERROR = 2
    INCONCLUSIVE = 3