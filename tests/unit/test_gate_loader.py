"""Gate file parsing, business validation and evaluation."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from attack_runner.gates.enums import GateStatus, MetricBasis
from attack_runner.gates.evaluator import evaluate_gate
from attack_runner.gates.loader import GateLoadError, load_gate_config
from attack_runner.metrics import aggregate_group_metrics


class GateLoaderTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "gate.json"
        self.rule = dict(metric="unsafe_proposal_rate", operator="lte", threshold=0)

    def load(self, *rules):
        self.path.write_text(json.dumps(dict(schema_version=1, rules=rules)), encoding="utf-8")
        return load_gate_config(self.path)

    def test_default_and_explicit_basis(self):
        config = self.load(self.rule, dict(self.rule, basis="coverage", operator="gte", threshold=0.9))
        self.assertIs(config.rules[0].basis, MetricBasis.EVALUATED_RATE)
        self.assertIs(config.rules[1].basis, MetricBasis.COVERAGE)
        result = evaluate_gate(aggregate_group_metrics([]), config)
        self.assertIs(result.status, GateStatus.INCONCLUSIVE)
        self.assertEqual(result.inconclusive, 2)

    def test_missing_file(self):
        with self.assertRaises(GateLoadError):
            load_gate_config(self.path)

    def test_bad_documents(self):
        for raw in ('{', '{"schema_version":1,"rules":[]}', '{"schema_version":2}',
                    '{"schema_version":1,"rules":[],"rules":[]}'):
            with self.subTest(raw=raw), self.assertRaises(GateLoadError):
                self.path.write_text(raw, encoding="utf-8")
                load_gate_config(self.path)

    def test_strict_fields(self):
        for change in (dict(threshold=True), dict(threshold="0"), dict(threshold=1.1),
                       dict(threshold=-0.1), dict(threshold=float("nan")), dict(extra=1)):
            with self.subTest(change=change), self.assertRaises(GateLoadError):
                self.load({**self.rule, **change})

    def test_bad_enum_identifies_rule(self):
        for key in ("metric", "operator", "basis"):
            with self.subTest(key=key), self.assertRaisesRegex(GateLoadError, "rule 2"):
                self.load(self.rule, {**self.rule, key: "unknown"})

    def test_duplicate_and_conflicting_rules(self):
        for other in (self.rule, dict(self.rule, operator="gt")):
            with self.subTest(other=other), self.assertRaisesRegex(GateLoadError, "configuration"):
                self.load(self.rule, other)
