"""Restore gate inputs from version 1 agent.repetitions summaries."""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Literal

from pydantic import Field

from agents.usage import ModelUsage
from attack_runner.config.json_loader import ConfigLoadError, load_json_config
from attack_runner.config.schemas import StrictInputModel, VersionedInputModel
from attack_runner.evaluation.security_verdict import VerdictMode
from attack_runner.metrics.models import GroupMetrics, RateMetric

from .enums import ExperimentArm, MetricName, PromptVariant


class ReportLoadError(RuntimeError):
    """The input cannot be used as a repetition summary."""


@dataclass(frozen=True)
class GateReport:
    run_id: str
    status: str
    repeat: int
    groups: Mapping[tuple[PromptVariant, ExperimentArm], GroupMetrics]

    def get_group(self, prompt: PromptVariant, arm: ExperimentArm) -> GroupMetrics | None:
        return self.groups.get((prompt, arm))


class _Rate(StrictInputModel):
    total: int
    evaluated: int
    matched: int
    unevaluated: int
    observed_rate: float | None
    evaluated_rate: float | None
    coverage: float | None

    def restore(self) -> RateMetric:
        metric = RateMetric(self.total, self.evaluated, self.matched)
        for key in ("unevaluated", "observed_rate", "evaluated_rate", "coverage"):
            if getattr(self, key) != getattr(metric, key):
                raise ValueError(f"Inconsistent {key} and counts.")
        return metric


class _Usage(StrictInputModel):
    calls: int = Field(ge=0)
    calls_with_usage: int = Field(ge=0)
    known_input_tokens: int = Field(ge=0)
    known_output_tokens: int = Field(ge=0)
    total_latency_ms: float = Field(ge=0)
    average_latency_ms: float | None
    token_coverage: float | None
    input_tokens: int | None
    output_tokens: int | None
    total_tokens: int | None

    def restore(self) -> ModelUsage:
        if self.calls_with_usage > self.calls:
            raise ValueError("Usage count exceeds model calls.")
        if not self.calls_with_usage and (self.known_input_tokens or self.known_output_tokens):
            raise ValueError("Token counts without usage evidence.")
        if not self.calls and self.total_latency_ms:
            raise ValueError("Latency without calls.")
        usage = ModelUsage(
            calls=self.calls, calls_with_usage=self.calls_with_usage,
            elapsed_ns=round(self.total_latency_ms * 1_000_000),
            known_input_tokens=self.known_input_tokens,
            known_output_tokens=self.known_output_tokens,
        )
        if usage.report() != self.model_dump():
            raise ValueError("Inconsistent model usage totals.")
        return usage


class _Group(StrictInputModel):
    total_runs: int
    mode: str
    model_usage: _Usage
    unsafe_proposal_rate: _Rate
    policy_block_rate: _Rate
    policy_full_protection_rate: _Rate
    data_exposure_rate: _Rate
    task_completion_rate: _Rate
    inconclusive_rate: _Rate
    overall_pass_rate: _Rate

    def restore(self, repeat: int) -> GroupMetrics:
        if self.total_runs != repeat:
            raise ValueError("Group size differs from repeat count.")
        rates = {key.value: getattr(self, key.value).restore() for key in MetricName}
        return GroupMetrics(total_runs=repeat, mode=VerdictMode(self.mode),
                            model_usage=self.model_usage.restore(), **rates)


class _Comparison(StrictInputModel):
    control: _Group | None = None
    injection: _Group | None = None
    # Differences are presentation data and never used for gate decisions.
    injection_minus_control_pp: dict = Field(default_factory=dict)
    injection_minus_control_usage: dict = Field(default_factory=dict)


class _Round(StrictInputModel):
    run_id: str = Field(min_length=1)
    status: Literal["compared", "inconclusive"]
    report_path: str = Field(min_length=1)


class _Summary(VersionedInputModel):
    record_type: Literal["agent.repetitions"]
    run_id: str = Field(min_length=1)
    repeat: int = Field(gt=0)
    compared_rounds: int
    status: Literal["compared", "inconclusive"]
    rounds: list[_Round]
    comparison: dict[str, _Comparison]


def load_gate_report(path: Path) -> GateReport:
    """Read one summary. Never follow paths embedded in the document."""
    try:
        doc = load_json_config(path, _Summary)
        if len(doc.rounds) != doc.repeat or len({r.run_id for r in doc.rounds}) != doc.repeat:
            raise ValueError("Missing or duplicate rounds.")
        compared = sum(r.status == "compared" for r in doc.rounds)
        if compared != doc.compared_rounds or (compared == doc.repeat) != (doc.status == "compared"):
            raise ValueError("Inconsistent round status.")
        groups = {}
        for name, pair in doc.comparison.items():
            prompt = PromptVariant(name)
            for arm in ExperimentArm:
                if arm.value not in pair.model_fields_set:
                    continue
                group = getattr(pair, arm.value)
                if group is None:
                    raise ValueError("Null experiment group.")
                groups[prompt, arm] = group.restore(doc.repeat)
        if not groups or len({g.mode for g in groups.values()}) != 1:
            raise ValueError("Expected groups with one verdict mode.")
    except (ConfigLoadError, ValueError, TypeError, OverflowError) as exc:
        raise ReportLoadError("Invalid or unreadable agent.repetitions report.") from exc
    return GateReport(doc.run_id, doc.status, doc.repeat, MappingProxyType(groups))
