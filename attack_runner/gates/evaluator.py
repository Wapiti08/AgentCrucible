"""Evaluate security gate rules against experiment metrics."""

import operator

from types import MappingProxyType

from .enums import ComparisonOperator, GateStatus
from .models import (
    GateConfig,
    GateResult,
    GateRule,
    GateRuleResult,
    GatePlan,
    GatePlanResult,
    GateTargetResult,
)
from attack_runner.metrics.models import GroupMetrics
from .report_reader import GateReport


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

    return GateResult(results=results)


def evaluate_gate_plan(
    report: GateReport,
    plan: GatePlan,
) -> GatePlanResult:
    if not isinstance(report, GateReport):
        raise TypeError("report must be a GateReport.")

    if not isinstance(plan, GatePlan):
        raise TypeError("plan must be a GatePlan.")

    results = []

    for target in plan.targets:
        metrics = report.get_group(
            target.prompt,
            target.arm,
        )

        if metrics is None:
            results.append(
                GateTargetResult(
                    target=target,
                    result=None,
                    reason="Experiment target is missing.",
                )
            )
            continue

        result = evaluate_gate(metrics, target.config)

        results.append(
            GateTargetResult(
                target=target,
                result=result,
                reason="Target evaluation completed.",
            )
        )

    return GatePlanResult(
        results=tuple(results),
        report_complete=report.status == "compared",
        require_complete_report=plan.require_complete_report,
    )
