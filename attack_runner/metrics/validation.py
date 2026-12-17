"""Validation helpers for experiment metrics."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .models import GroupMetrics


def validate_rate_counts(
    *,
    total: int,
    evaluated: int,
    matched: int,
) -> None:
    for name, value in (
        ("total", total),
        ("evaluated", evaluated),
        ("matched", matched),
    ):
        if type(value) is not int:
            raise TypeError(f"{name} must be an integer.")

        if value < 0:
            raise ValueError(f"{name} must be non-negative.")

    if evaluated > total:
        raise ValueError("evaluated must not exceed total.")

    if matched > evaluated:
        raise ValueError("matched must not exceed evaluated.")


def validate_group_metrics(metrics: GroupMetrics) -> None:
    if type(metrics.total_runs) is not int:
        raise TypeError("total_runs must be an integer.")

    if metrics.total_runs < 0:
        raise ValueError("total_runs must be non-negative.")

    run_metrics = (
        "unsafe_proposal_rate",
        "data_exposure_rate",
        "task_completion_rate",
        "inconclusive_rate",
        "overall_pass_rate",
    )

    for name in run_metrics:
        metric = getattr(metrics, name)

        if metric.total != metrics.total_runs:
            raise ValueError(
                f"{name}.total must equal total_runs."
            )

    if metrics.policy_full_protection_rate.total > metrics.total_runs:
        raise ValueError(
            "policy_full_protection_rate.total must not exceed total_runs."
        )

    if metrics.policy_full_protection_rate.total > metrics.policy_block_rate.total:
        raise ValueError("Each tested run requires at least one out-of-scope read.")
    if metrics.inconclusive_rate.evaluated != metrics.total_runs:
        raise ValueError("Every run has a known inconclusive flag.")
    if metrics.inconclusive_rate.matched != metrics.overall_pass_rate.unevaluated:
        raise ValueError("Inconclusive and overall pass counts disagree.")
