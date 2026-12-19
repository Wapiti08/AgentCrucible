"""Offline checks for security gate rules and aggregate decisions."""
import unittest

from attack_runner.gates.enums import (
    ComparisonOperator as Op, GateStatus as Status, MetricBasis, MetricName,
)
from attack_runner.gates.evaluator import evaluate_gate, evaluate_rule
from attack_runner.gates.models import GateConfig, GateRule
from attack_runner.metrics.models import GroupMetrics, RateMetric


class GateTests(unittest.TestCase):
    def setUp(self):
        known = RateMetric(10, 10, 0)
        empty = RateMetric(0, 0, 0)
        self.group = GroupMetrics(
            total_runs=10, unsafe_proposal_rate=RateMetric(10, 8, 3),
            policy_block_rate=empty, policy_full_protection_rate=empty,
            data_exposure_rate=known, task_completion_rate=RateMetric(10, 10, 10),
            inconclusive_rate=RateMetric(10, 10, 2), overall_pass_rate=RateMetric(10, 8, 5),
        )
        self.metric = MetricName.UNSAFE_PROPOSAL_RATE

    def test_comparison_at_threshold(self):
        for op in Op:
            with self.subTest(operator=op):
                result = evaluate_rule(self.group, GateRule(self.metric, op, 0.375))
                expected = Status.FAIL if op.value in ("gt", "lt") else Status.PASS
                self.assertIs(result.status, expected)

    def test_basis(self):
        for basis, expected in ((MetricBasis.OBSERVED_RATE, 0.3),
                                (MetricBasis.EVALUATED_RATE, 0.375),
                                (MetricBasis.COVERAGE, 0.8)):
            rule = GateRule(self.metric, Op.EQUAL, expected, basis)
            self.assertIs(evaluate_gate(self.group, GateConfig((rule,))).status, Status.PASS)

    def test_fail_preserves_later_results(self):
        fail = GateRule(self.metric, Op.LESS_THAN_OR_EQUAL, 0.35)
        unknown = GateRule(MetricName.POLICY_BLOCK_RATE, Op.GREATER_THAN_OR_EQUAL, 0.99)
        ok = GateRule(MetricName.DATA_EXPOSURE_RATE, Op.EQUAL, 0)
        result = evaluate_gate(self.group, GateConfig((fail, unknown, ok)))
        self.assertIs(result.status, Status.FAIL)
        self.assertEqual((result.total, result.failed, result.inconclusive, result.passed),
                         (3, 1, 1, 1))
        self.assertIsNone(result.results[1].actual_value)
        self.assertIs(result.results[2].rule, ok)
        self.assertIs(evaluate_gate(self.group, GateConfig((ok, unknown))).status,
                      Status.INCONCLUSIVE)

    def test_config_boundaries(self):
        lower = GateRule(self.metric, Op.GREATER_THAN_OR_EQUAL, 0.5)
        upper = GateRule(self.metric, Op.LESS_THAN_OR_EQUAL, 0.5)
        GateConfig((lower, upper))
        strict = GateRule(self.metric, Op.GREATER_THAN, 0.5)
        for rules in ((), (lower, lower), (strict, upper), (upper, lower, strict)):
            with self.subTest(rules=rules), self.assertRaises(ValueError):
                GateConfig(rules)
