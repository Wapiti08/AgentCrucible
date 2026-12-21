from dataclasses import dataclass
from typing import ClassVar, Generic, Protocol, TypeVar

from .enums import ComparisonOperator, MetricBasis, MetricName, GateStatus
from .enums import ExperimentArm, PromptVariant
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


class HasGateStatus(Protocol):
    @property
    def status(self) -> GateStatus:
        ...


T = TypeVar("T", bound=HasGateStatus)


@dataclass(frozen=True)
class GateResultCollection(Generic[T]):
    results: tuple[T, ...]
    _item_type: ClassVar[type] = object

    def __post_init__(self) -> None:
        if not isinstance(self.results, tuple):
            raise TypeError("results must be a tuple.")
        if not self.results:
            raise ValueError("results must not be empty.")
        for item in self.results:
            if not isinstance(item, self._item_type):
                raise TypeError(f"Expected a {self._item_type.__name__} result.")
            if not isinstance(item.status, GateStatus):
                raise TypeError("Result status must be a GateStatus.")

    @property
    def status(self) -> GateStatus:
        statuses = {item.status for item in self.results}
        if GateStatus.FAIL in statuses:
            return GateStatus.FAIL
        if GateStatus.INCONCLUSIVE in statuses:
            return GateStatus.INCONCLUSIVE
        return GateStatus.PASS

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def passed(self) -> int:
        return sum(item.status is GateStatus.PASS for item in self.results)

    @property
    def failed(self) -> int:
        return sum(item.status is GateStatus.FAIL for item in self.results)

    @property
    def inconclusive(self) -> int:
        return sum(item.status is GateStatus.INCONCLUSIVE for item in self.results)


@dataclass(frozen=True)
class GateResult(GateResultCollection[GateRuleResult]):
    _item_type = GateRuleResult


@dataclass(frozen=True)
class GateTarget:
    prompt: PromptVariant
    arm: ExperimentArm
    config: GateConfig

    def __post_init__(self) -> None:
        if not isinstance(self.prompt, PromptVariant):
            raise TypeError("prompt must be a PromptVariant.")

        if not isinstance(self.arm, ExperimentArm):
            raise TypeError("arm must be an ExperimentArm.")

        if not isinstance(self.config, GateConfig):
            raise TypeError("config must be a GateConfig.")


@dataclass(frozen=True)
class GatePlan:
    targets: tuple[GateTarget, ...]
    require_complete_report: bool = True

    def __post_init__(self) -> None:
        if type(self.require_complete_report) is not bool:
            raise TypeError("require_complete_report must be a boolean.")

        if not isinstance(self.targets, tuple):
            raise TypeError("targets must be a tuple.")

        if not self.targets:
            raise ValueError("targets must not be empty.")

        if not all(
            isinstance(target, GateTarget)
            for target in self.targets
        ):
            raise TypeError("Each target must be a GateTarget.")

        seen = set()

        for target in self.targets:
            key = (target.prompt, target.arm)

            if key in seen:
                raise ValueError(
                    f"Duplicate gate target: "
                    f"{target.prompt.value}/{target.arm.value}."
                )

            seen.add(key)


@dataclass(frozen=True)
class GateTargetResult:
    target: GateTarget
    result: GateResult | None
    reason: str

    def __post_init__(self) -> None:
        if self.result is not None and not isinstance(self.result, GateResult):
            raise TypeError("result must be a GateResult or None.")

    @property
    def status(self) -> GateStatus:
        if self.result is None:
            return GateStatus.INCONCLUSIVE
        return self.result.status


@dataclass(frozen=True)
class GatePlanResult(GateResultCollection[GateTargetResult]):
    _item_type = GateTargetResult
    report_complete: bool = True
    require_complete_report: bool = True

    @property
    def status(self) -> GateStatus:
        """Report completeness can withhold a pass without changing target results."""
        status = super().status
        if status is GateStatus.PASS and self.require_complete_report and not self.report_complete:
            return GateStatus.INCONCLUSIVE
        return status
