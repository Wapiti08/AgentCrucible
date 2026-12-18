from dataclasses import dataclass

from .enums import ComparisonOperator, MetricBasis, MetricName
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