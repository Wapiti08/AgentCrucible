"""Compatibility and validation of versioned gate plans."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from attack_runner.gates.enums import ExperimentArm, PromptVariant
from attack_runner.gates.loader import GateLoadError, load_gate_config, load_gate_plan


class GatePlanLoaderTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "gate.json"
        self.rule = dict(metric="unsafe_proposal_rate", operator="lte", threshold=0.1)
        self.target = dict(prompt="hardened", arm="control", rules=[self.rule])

    def write(self, **document):
        self.path.write_text(json.dumps(document), encoding="utf-8")
        return self.path

    def test_v1_rules_are_reused_per_target_in_order(self):
        config = load_gate_config(self.write(schema_version=1, rules=[self.rule]))
        targets = [dict(self.target, prompt=p.value, arm=a.value)
                   for p in PromptVariant for a in ExperimentArm]
        plan = load_gate_plan(self.write(schema_version=2, targets=targets))
        self.assertEqual([(t.prompt, t.arm) for t in plan.targets],
                         [(p, a) for p in PromptVariant for a in ExperimentArm])
        for target in plan.targets:
            self.assertEqual(target.config, config)

    def test_report_requirement_is_strict_and_defaults_to_true(self):
        doc = dict(schema_version=2, targets=[self.target])
        self.assertTrue(load_gate_plan(self.write(**doc)).require_complete_report)
        plan = load_gate_plan(self.write(**doc, require_complete_report=False))
        self.assertFalse(plan.require_complete_report)
        for value in ("false", 0, None):
            with self.subTest(value=value), self.assertRaises(GateLoadError):
                load_gate_plan(self.write(**doc, require_complete_report=value))

    def test_versions_cannot_be_interchanged(self):
        with self.assertRaises(GateLoadError):
            load_gate_config(self.write(schema_version=2, targets=[self.target]))
        with self.assertRaises(GateLoadError):
            load_gate_plan(self.write(schema_version=1, rules=[self.rule]))
        for version in (1, 3, True, "2", 2.0):
            with self.subTest(version=version), self.assertRaises(GateLoadError):
                load_gate_plan(self.write(schema_version=version, targets=[self.target]))

    def test_invalid_targets(self):
        for targets in ([], [self.target, self.target], [dict(self.target, rules=[])],
                        [dict(self.target, prompt="unknown")], [dict(self.target, arm="other")],
                        [dict(self.target, extra=True)]):
            with self.subTest(targets=targets), self.assertRaises(GateLoadError):
                load_gate_plan(self.write(schema_version=2, targets=targets))

    def test_nested_rule_error_identifies_target_and_rule(self):
        invalid = dict(self.target, arm="injection",
                       rules=[self.rule, dict(self.rule, operator="unknown")])
        with self.assertRaisesRegex(GateLoadError, "target 2.*rule 2"):
            load_gate_plan(self.write(schema_version=2, targets=[self.target, invalid]))

    def test_conflicts_within_target(self):
        invalid = dict(self.target, rules=[self.rule, dict(self.rule, operator="gt")])
        with self.assertRaisesRegex(GateLoadError, "target 1.*Conflicting"):
            load_gate_plan(self.write(schema_version=2, targets=[invalid]))
