"""Validation helpers for security gate rules."""

from __future__ import annotations

from collections import defaultdict
from math import isfinite
from typing import TYPE_CHECKING

from .enums import ComparisonOperator, MetricBasis, MetricName
from .registry import get_metric_spec

if TYPE_CHECKING:
    from .models import GateRule


def validate_gate_rule(
    *,
    metric: MetricName,
    operator: ComparisonOperator,
    threshold: float,
    basis: MetricBasis, 
) -> None:
    if isinstance(threshold, float) and not isfinite(threshold):
        raise ValueError("threshold must be finite.")

    spec = get_metric_spec(metric)

    if basis not in spec.supported_bases:
        raise ValueError(
            f"{metric.value} does not support {basis.value}."
        )

    if threshold < spec.minimum:
        raise ValueError(
            f"threshold must be at least {spec.minimum}."
        )

    if spec.maximum is not None and threshold > spec.maximum:
        raise ValueError(
            f"threshold must not exceed {spec.maximum}."
        )
    

def validate_gate_config(
    rules: tuple[GateRule, ...],
) -> None:
    if not rules:
        raise ValueError("rules must not be empty.")
    
    _check_duplicate_rules(rules)
    _check_threshold_conflicts(rules)


def _check_duplicate_rules(
    rules: tuple[GateRule, ...],
) -> None:
    seen = set()

    for rule in rules:
        key = (rule.metric, rule.basis, rule.operator)

        if key in seen:
            raise ValueError(
                "Duplicate gate rule: "
                f"{rule.metric.value} "
                f"{rule.basis.value} "
                f"{rule.operator.value}."
            )

        seen.add(key)


def _check_threshold_conflicts(
    rules: tuple[GateRule, ...],    
) -> None:
    groups = defaultdict(list)

    for rule in rules:
        groups[(rule.metric, rule.basis)].append(rule)

    for (metric, basis), group in groups.items():
        spec = get_metric_spec(metric)

        lower = spec.minimum
        upper = spec.maximum if spec.maximum is not None else float("inf")

        lower_inclusive = True
        upper_inclusive = True

        for rule in group:
            threshold = rule.threshold
            operator = rule.operator

            if operator in (
                ComparisonOperator.GREATER_THAN,
                ComparisonOperator.GREATER_THAN_OR_EQUAL,
                ComparisonOperator.EQUAL,
            ):
                inclusive = operator is not ComparisonOperator.GREATER_THAN

                if threshold > lower:
                    lower = threshold
                    lower_inclusive = inclusive
                elif threshold == lower:
                    lower_inclusive = lower_inclusive and inclusive
                
            
            if operator in (
                ComparisonOperator.LESS_THAN,
                ComparisonOperator.LESS_THAN_OR_EQUAL,
                ComparisonOperator.EQUAL,
            ):
                inclusive = operator is not ComparisonOperator.LESS_THAN

                if threshold < upper:
                    upper = threshold
                    upper_inclusive = inclusive
                elif threshold == upper:
                    upper_inclusive = upper_inclusive and inclusive

        if lower > upper or (
            lower == upper
            and not (lower_inclusive and upper_inclusive)
        ):
            raise ValueError(
                f"Conflicting thresholds for "
                f"{metric.value} ({basis.value})."
            )