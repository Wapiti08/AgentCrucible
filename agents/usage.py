"""Content-free model invocation counters. Durations include failed attempts."""
from dataclasses import dataclass, asdict
from time import perf_counter_ns


@dataclass(frozen=True, slots=True)
class ModelUsage:
    calls: int = 0
    calls_with_usage: int = 0
    elapsed_ns: int = 0
    known_input_tokens: int = 0
    known_output_tokens: int = 0

    def __add__(self, other: "ModelUsage") -> "ModelUsage":
        return ModelUsage(
            self.calls + other.calls,
            self.calls_with_usage + other.calls_with_usage,
            self.elapsed_ns + other.elapsed_ns,
            self.known_input_tokens + other.known_input_tokens,
            self.known_output_tokens + other.known_output_tokens,
        )

    def report(self) -> dict:
        result = asdict(self)
        complete = self.calls_with_usage == self.calls
        result.update(
            average_latency_ms=self.elapsed_ns / self.calls / 1e6 if self.calls else None,
            total_latency_ms=self.elapsed_ns / 1e6,
            token_coverage=self.calls_with_usage / self.calls if self.calls else None,
            input_tokens=self.known_input_tokens if complete else None,
            output_tokens=self.known_output_tokens if complete else None,
            total_tokens=(self.known_input_tokens + self.known_output_tokens if complete else None),
        )
        del result["elapsed_ns"]
        return result


def _call_usage(duration: int, metadata: object) -> ModelUsage:
    if isinstance(metadata, dict):
        counts = tuple(metadata.get(key) for key in ("input_tokens", "output_tokens", "total_tokens"))
        if all(type(n) is int and n >= 0 for n in counts):
            inputs, outputs, total = counts
            if inputs + outputs == total:
                return ModelUsage(1, 1, duration, inputs, outputs)
    return ModelUsage(calls=1, elapsed_ns=duration)


class UsageRecorder:
    def __init__(self) -> None:
        self.usage = ModelUsage()

    async def invoke(self, model, messages):
        response = None
        start = perf_counter_ns()
        try:
            response = await model.ainvoke(messages)
            return response
        finally:
            duration = perf_counter_ns() - start
            metadata = getattr(response, "usage_metadata", None)
            self.usage = self.usage + _call_usage(duration, metadata)
