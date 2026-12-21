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
from .enums import ExperimentArm, PromptVariant
from .models import GatePlan, GateTarget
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


class GateTargetInput(StrictInputModel):
    prompt: str = Field(min_length=1)
    arm: str = Field(min_length=1)
    rules: list[GateRuleInput] = Field(min_length=1)


class GatePlanInput(StrictInputModel):
    require_complete_report: bool = True
    schema_version: int = Field(ge=2, le=2)
    targets: list[GateTargetInput] = Field(min_length=1)


def _build_gate_config(
    inputs: list[GateRuleInput],
) -> GateConfig:
    rules = []

    for index, item in enumerate(inputs, start=1):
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

    return _build_gate_config(document.rules)


def _build_gate_plan(
    document: GatePlanInput,
) -> GatePlan:
    targets = []

    for index, item in enumerate(document.targets, start=1):
        try:
            target = GateTarget(
                prompt=PromptVariant(item.prompt),
                arm=ExperimentArm(item.arm),
                config=_build_gate_config(item.rules),
            )
        except (TypeError, ValueError, GateLoadError) as exc:
            raise GateLoadError(
                f"Invalid gate target {index}: {exc}"
            ) from exc

        targets.append(target)

    try:
        return GatePlan(
            targets=tuple(targets),
            require_complete_report=document.require_complete_report,
        )
    except (TypeError, ValueError) as exc:
        raise GateLoadError(
            f"Invalid gate plan: {exc}"
        ) from exc


# public interfaces
def load_gate_plan(path: Path) -> GatePlan:
    try:
        document = load_json_config(path, GatePlanInput)
    except ConfigLoadError as exc:
        raise GateLoadError(str(exc)) from exc

    return _build_gate_plan(document)
