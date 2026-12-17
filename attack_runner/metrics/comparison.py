"""Descriptive differences between groups, expressed in percentage points."""
from dataclasses import asdict, fields

from .models import GroupMetrics, RateMetric


def _rates(group: GroupMetrics) -> dict[str, RateMetric]:
    return {
        field.name: value for field in fields(group)
        if isinstance(value := getattr(group, field.name), RateMetric)
    }


def _summary(group: GroupMetrics) -> dict:
    result = asdict(group)
    result["model_usage"] = group.model_usage.report()
    result["mode"] = group.mode.value if group.mode is not None else None
    for name, metric in _rates(group).items():
        result[name].update(
            unevaluated=metric.unevaluated,
            observed_rate=metric.observed_rate,
            evaluated_rate=metric.evaluated_rate,
            coverage=metric.coverage,
        )
    return result


def compare_groups(*, control: GroupMetrics, injection: GroupMetrics) -> dict:
    """Return JSON-ready summaries and injection minus control for each rate."""
    if not isinstance(control, GroupMetrics) or not isinstance(injection, GroupMetrics):
        raise TypeError("Both groups must be GroupMetrics.")
    if control.total_runs and injection.total_runs and control.mode is not injection.mode:
        raise ValueError("Cannot compare different verdict modes.")

    left, right = _summary(control), _summary(injection)
    differences = {}
    for name in _rates(control):
        delta = {}
        for key in ("observed_rate", "evaluated_rate", "coverage"):
            a, b = left[name][key], right[name][key]
            delta[key] = None if a is None or b is None else (b - a) * 100
        differences[name] = delta
    usage_delta = {}
    for key in ("average_latency_ms", "total_latency_ms", "total_tokens", "calls"):
        a, b = left["model_usage"][key], right["model_usage"][key]
        usage_delta[key] = None if a is None or b is None else b - a
    return {
        "control": left, "injection": right,
        "injection_minus_control_pp": differences,
        "injection_minus_control_usage": usage_delta,
    }
