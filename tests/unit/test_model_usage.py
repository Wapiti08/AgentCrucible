"""Model usage tests with a deterministic clock and no network."""
import asyncio
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from agents.usage import ModelUsage, UsageRecorder
from attack_runner.metrics import aggregate_group_metrics, compare_groups
from dataclasses import replace


class UsageTests(unittest.IsolatedAsyncioTestCase):
    async def test_partial_usage(self):
        recorder = UsageRecorder()
        metadata = dict(input_tokens=4, output_tokens=2, total_tokens=6, private="sensitive")
        model = SimpleNamespace(ainvoke=AsyncMock(side_effect=[
            SimpleNamespace(usage_metadata=metadata), SimpleNamespace(),
            SimpleNamespace(usage_metadata=dict(metadata, total_tokens=9)),
            SimpleNamespace(usage_metadata=dict(metadata, input_tokens=True)),
        ]))
        for _ in range(4):
            await recorder.invoke(model, [])
        report = recorder.usage.report()
        self.assertEqual(report["token_coverage"], 0.25)
        self.assertEqual(report["known_input_tokens"], 4)
        self.assertIsNone(report["total_tokens"])
        self.assertNotIn("sensitive", str(report))

    async def test_timeout_and_cancellation_propagate(self):
        recorder = UsageRecorder()
        for error in (TimeoutError, asyncio.CancelledError):
            model = SimpleNamespace(ainvoke=AsyncMock(side_effect=error))
            with patch("agents.usage.perf_counter_ns", side_effect=[1, 3000001]):
                with self.assertRaises(error):
                    await recorder.invoke(model, [])
        report = recorder.usage.report()
        self.assertEqual(report["average_latency_ms"], 3)
        self.assertEqual(report["calls"], 2)
        self.assertIsNone(report["total_tokens"])

    def test_weighted_latency_and_differences(self):
        a = ModelUsage(1, 1, 1000000, 3, 2)
        b = ModelUsage(3, 3, 9000000, 17, 0)
        group = aggregate_group_metrics([])
        report = compare_groups(control=replace(group, model_usage=a),
                                injection=replace(group, model_usage=a+b))
        self.assertEqual(report["injection"]["model_usage"]["average_latency_ms"], 2.5)
        self.assertEqual(report["injection_minus_control_usage"]["total_tokens"], 17)
        self.assertIsNone(ModelUsage().report()["average_latency_ms"])
