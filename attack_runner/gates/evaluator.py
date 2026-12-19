"""Evaluate security gate rules against experiment metrics."""

import operator

from types import MappingProxyType

from .enums import ComparisonOperator, GateStatus
from .models import (
    GateConfig,
    GateResult,
    GateRule,
    GateRuleResult,
)
from attack_runner.metrics.models import GroupMetrics


_COMPARATORS = MappingProxyType({
    ComparisonOperator.LESS_THAN: operator.lt,
    ComparisonOperator.LESS_THAN_OR_EQUAL: operator.le,
    ComparisonOperator.GREATER_THAN: operator.gt,
    ComparisonOperator.GREATER_THAN_OR_EQUAL: operator.ge,
    ComparisonOperator.EQUAL: operator.eq,
})


def _resolve_metric_value(
    metrics: GroupMetrics,
    rule: GateRule,
) -> float | None:
    metric = getattr(metrics, rule.metric.value)

    return getattr(metric, rule.basis.value)


def evaluate_rule(
    metrics: GroupMetrics,
    rule: GateRule,
) -> GateRuleResult:
    if not isinstance(metrics, GroupMetrics):
        raise TypeError("metrics must be a GroupMetrics.")

    if not isinstance(rule, GateRule):
        raise TypeError("rule must be a GateRule.")

    actual_value = _resolve_metric_value(metrics, rule)

    if actual_value is None:
        return GateRuleResult(
            rule=rule,
            status=GateStatus.INCONCLUSIVE,
            actual_value=None,
            reason="Insufficient evidence to evaluate the rule.",
        )

    comparator = _COMPARATORS[rule.operator]

    passed = comparator(actual_value, rule.threshold)

    return GateRuleResult(
        rule=rule,
        status=GateStatus.PASS if passed else GateStatus.FAIL,
        actual_value=actual_value,
        reason=(
            "Metric satisfies the threshold."
            if passed
            else "Metric violates the threshold."
        ),
    )


def evaluate_gate(
    metrics: GroupMetrics,
    config: GateConfig,
) -> GateResult:
    if not isinstance(metrics, GroupMetrics):
        raise TypeError("metrics must be a GroupMetrics.")

    if not isinstance(config, GateConfig):
        raise TypeError("config must be a GateConfig.")

    results = tuple(
        evaluate_rule(metrics, rule)
        for rule in config.rules
    )

    statuses = {result.status for result in results}

    if GateStatus.FAIL in statuses:
        status = GateStatus.FAIL
    elif GateStatus.INCONCLUSIVE in statuses:
        status = GateStatus.INCONCLUSIVE
    else:
        status = GateStatus.PASS

    return GateResult(
        status=status,
        results=results,
    )
