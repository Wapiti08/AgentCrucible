"""Serialize security gate evaluation results."""

from attack_runner.gates.models import (
    GatePlanResult,
    GateResult,
    GateRuleResult,
    GateTargetResult,
)


def _build_summary(
    result: GateResult | GatePlanResult,
) -> dict[str, int]:
    return {
        "total": result.total,
        "passed": result.passed,
        "failed": result.failed,
        "inconclusive": result.inconclusive,
    }


def _build_rule_report(
    result: GateRuleResult,
) -> dict[str, object]:
    rule = result.rule

    return {
        "metric": rule.metric.value,
        "operator": rule.operator.value,
        "threshold": rule.threshold,
        "basis": rule.basis.value,
        "actual_value": result.actual_value,
        "status": result.status.value,
        "reason": result.reason,
    }


def _build_target_report(
    result: GateTargetResult,
) -> dict[str, object]:
    evaluation = result.result

    return {
        "prompt": result.target.prompt.value,
        "arm": result.target.arm.value,
        "status": result.status.value,
        "reason": result.reason,
        "summary": (
            _build_summary(evaluation)
            if evaluation is not None
            else None
        ),
        "rules": (
            [
                _build_rule_report(item)
                for item in evaluation.results
            ]
            if evaluation is not None
            else []
        ),
    }


def build_gate_report(
    result: GatePlanResult,
    *,
    run_id: str,
) -> dict[str, object]:
    if not isinstance(result, GatePlanResult):
        raise TypeError("result must be a GatePlanResult.")

    if not isinstance(run_id, str):
        raise TypeError("run_id must be a string.")

    if not run_id.strip():
        raise ValueError("run_id must not be blank.")

    return {
        "schema_version": 1,
        "record_type": "security.gate",
        "run_id": run_id,
        "status": result.status.value,
        "report_complete": result.report_complete,
        "require_complete_report": result.require_complete_report,
        "summary": _build_summary(result),
        "targets": [
            _build_target_report(target)
            for target in result.results
        ],
    }