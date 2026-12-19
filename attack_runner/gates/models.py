from dataclasses import dataclass

from .enums import ComparisonOperator, MetricBasis, MetricName, GateStatus
from .validation import validate_gate_config, validate_gate_rule


@dataclass(frozen=True)
class GateRule:
    metric: MetricName
    operator: ComparisonOperator
    threshold: float
    basis: MetricBasis = MetricBasis.EVALUATED_RATE

    def __post_init__(self) -> None:
        if not isinstance(self.metric, MetricName):
            raise TypeError("metric must be a MetricName.")

        if not isinstance(self.operator, ComparisonOperator):
            raise TypeError("operator must be a ComparisonOperator.")

        if type(self.threshold) not in (int, float):
            raise TypeError("threshold must be numeric.")

        if not isinstance(self.basis, MetricBasis):
            raise TypeError("basis must be a MetricBasis.")

        validate_gate_rule(
            metric=self.metric,
            operator=self.operator,
            threshold=self.threshold,
            basis=self.basis,
        )


@dataclass(frozen=True)
class GateConfig:
    rules: tuple[GateRule, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.rules, tuple):
            raise TypeError("rules must be a tuple.")

        if not all(isinstance(rule, GateRule) for rule in self.rules):
            raise TypeError("Each rule must be a GateRule.")

        validate_gate_config(self.rules)


@dataclass(frozen=True)
class GateRuleResult:
    rule: GateRule
    status: GateStatus
    actual_value: float | None
    reason: str


@dataclass(frozen=True)
class GateResult:
    status: GateStatus
    results: tuple[GateRuleResult, ...]

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def passed(self) -> int:
        return sum(
            result.status is GateStatus.PASS
            for result in self.results
        )

    @property
    def failed(self) -> int:
        return sum(
            result.status is GateStatus.FAIL
            for result in self.results
        )

    @property
    def inconclusive(self) -> int:
        return sum(
            result.status is GateStatus.INCONCLUSIVE
            for result in self.results
        )
