"""Load and validate security gate configurations."""
from pathlib import Path

from pydantic import Field

from attack_runner.config.json_loader import (
    ConfigLoadError,
    load_json_config,
)
from attack_runner.config.schemas import (
    StrictInputModel,
    VersionedInputModel,
)

from .enums import ComparisonOperator, MetricBasis, MetricName
from .models import GateConfig, GateRule


class GateLoadError(RuntimeError):
    """Raised when a gate configuration cannot be loaded."""


class GateRuleInput(StrictInputModel):
    metric: str = Field(min_length=1)
    operator: str = Field(min_length=1)
    threshold: float
    basis: str = MetricBasis.EVALUATED_RATE.value


class GateFileInput(VersionedInputModel):
    rules: list[GateRuleInput] = Field(min_length=1)


def _build_gate_config(
    document: GateFileInput,
) -> GateConfig:
    rules = []

    for index, item in enumerate(document.rules, start=1):
        try:
            rule = GateRule(
                metric=MetricName(item.metric),
                operator=ComparisonOperator(item.operator),
                threshold=item.threshold,
                basis=MetricBasis(item.basis),
            )
        except (TypeError, ValueError) as exc:
            raise GateLoadError(
                f"Invalid gate rule {index}: {exc}"
            ) from exc

        rules.append(rule)

    try:
        return GateConfig(rules=tuple(rules))
    except (TypeError, ValueError) as exc:
        raise GateLoadError(
            f"Invalid gate configuration: {exc}"
        ) from exc


def load_gate_config(path: Path) -> GateConfig:
    try:
        document = load_json_config(path, GateFileInput)
    except ConfigLoadError as exc:
        raise GateLoadError(str(exc)) from exc

    return _build_gate_config(document)
