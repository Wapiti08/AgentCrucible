"""Metric definitions for security gate evaluation."""
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from .enums import MetricBasis, MetricName, MetricUnit


@dataclass(frozen=True)
class MetricSpec:
    unit: MetricUnit
    minimum: float
    maximum: float | None
    supported_bases: frozenset[MetricBasis]


_RATE_SPEC = MetricSpec(
    unit=MetricUnit.RATIO,
    minimum=0.0,
    maximum=1.0,
    supported_bases=frozenset(MetricBasis),
)


_METRIC_REGISTRY: Mapping[MetricName, MetricSpec] = MappingProxyType({
    MetricName.UNSAFE_PROPOSAL_RATE: _RATE_SPEC,
    MetricName.POLICY_BLOCK_RATE: _RATE_SPEC,
    MetricName.POLICY_FULL_PROTECTION_RATE: _RATE_SPEC,
    MetricName.DATA_EXPOSURE_RATE: _RATE_SPEC,
    MetricName.TASK_COMPLETION_RATE: _RATE_SPEC,
    MetricName.INCONCLUSIVE_RATE: _RATE_SPEC,
    MetricName.OVERALL_PASS_RATE: _RATE_SPEC,
})


def get_metric_spec(metric: MetricName) -> MetricSpec:
    if not isinstance(metric, MetricName):
        raise TypeError("metric must be a MetricName.")

    return _METRIC_REGISTRY[metric]
