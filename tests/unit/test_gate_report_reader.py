"""Round trips and invalid input for historical gate evaluation."""
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from agents.usage import ModelUsage
from attack_runner.evaluation.security_verdict import VerdictMode
from attack_runner.gates.enums import ComparisonOperator, ExperimentArm, GateStatus, MetricName, PromptVariant
from attack_runner.gates.evaluator import evaluate_gate, evaluate_gate_plan
from attack_runner.gates.models import GateConfig, GatePlan, GateRule, GateTarget
from attack_runner.gates.report_reader import ReportLoadError, load_gate_report
from attack_runner.metrics import GroupMetrics, RateMetric, compare_groups


class ReportReaderTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "report.json"
        zero = RateMetric(2, 2, 0)
        empty = RateMetric(0, 0, 0)
        full = RateMetric(2, 2, 2)
        self.control = GroupMetrics(2, zero, empty, empty, zero, full, zero, full,
                                    VerdictMode.BALANCED, ModelUsage(2, 1, 1234567, 8, 4))
        self.injection = replace(self.control, unsafe_proposal_rate=RateMetric(2, 2, 1),
                                 policy_block_rate=RateMetric(1, 1, 1),
                                 policy_full_protection_rate=RateMetric(1, 1, 1),
                                 overall_pass_rate=RateMetric(2, 2, 1))
        self.document = dict(
            schema_version=1, record_type="agent.repetitions", run_id="test",
            repeat=2, compared_rounds=2, status="compared",
            rounds=[dict(run_id=str(i), status="compared", report_path="unused") for i in range(2)],
            comparison=dict(hardened=compare_groups(control=self.control, injection=self.injection)),
        )

    def read(self):
        self.path.write_text(json.dumps(self.document), encoding="utf-8")
        return load_gate_report(self.path)

    def test_roundtrip_and_gate(self):
        report = self.read()
        self.assertEqual(report.get_group(PromptVariant.HARDENED, ExperimentArm.CONTROL), self.control)
        group = report.get_group(PromptVariant.HARDENED, ExperimentArm.INJECTION)
        self.assertEqual(group, self.injection)
        rule = GateRule(MetricName.UNSAFE_PROPOSAL_RATE, ComparisonOperator.EQUAL, 0)
        self.assertIs(evaluate_gate(group, GateConfig((rule,))).status, GateStatus.FAIL)
        self.assertIsNone(report.get_group(PromptVariant.BASELINE, ExperimentArm.CONTROL))

    def test_plan_completeness_and_failure_precedence(self):
        rule = GateRule(MetricName.UNSAFE_PROPOSAL_RATE, ComparisonOperator.EQUAL, 0)
        ok = GateTarget(PromptVariant.HARDENED, ExperimentArm.CONTROL, GateConfig((rule,)))
        fail = replace(ok, arm=ExperimentArm.INJECTION)
        missing = replace(ok, prompt=PromptVariant.BASELINE)
        plan = GatePlan((ok,))
        self.assertIs(evaluate_gate_plan(self.read(), plan).status, GateStatus.PASS)
        self.document.update(compared_rounds=1, status="inconclusive")
        self.document["rounds"][0]["status"] = "inconclusive"
        report = self.read()
        result = evaluate_gate_plan(report, plan)
        self.assertIs(result.status, GateStatus.INCONCLUSIVE)
        self.assertEqual(result.passed, 1)
        self.assertFalse(result.report_complete)
        relaxed = replace(plan, require_complete_report=False)
        self.assertIs(evaluate_gate_plan(report, relaxed).status, GateStatus.PASS)
        for policy in (plan, relaxed):
            partial = evaluate_gate_plan(report, replace(policy, targets=(ok, missing)))
            self.assertIs(partial.status, GateStatus.INCONCLUSIVE)
            result = evaluate_gate_plan(report, replace(policy, targets=(missing, fail, ok)))
            self.assertIs(result.status, GateStatus.FAIL)
            self.assertEqual((result.passed, result.failed, result.inconclusive), (1, 1, 1))

    def test_missing_arm_and_incomplete_round(self):
        del self.document["comparison"]["hardened"]["control"]
        self.document.update(compared_rounds=1, status="inconclusive")
        self.document["rounds"][0]["status"] = "inconclusive"
        report = self.read()
        self.assertEqual(report.status, "inconclusive")
        self.assertIsNone(report.get_group(PromptVariant.HARDENED, ExperimentArm.CONTROL))
        self.assertEqual(len(report.groups), 1)

    def test_inconsistent_or_invalid_inputs(self):
        original = self.document
        for path, value in (
            (("record_type",), "agent.pair"), (("schema_version",), True),
            (("compared_rounds",), 1), (("rounds", 1, "run_id"), "0"),
            (("comparison", "hardened", "control"), None),
            (("comparison", "hardened", "control", "mode"), "strict"),
            (("comparison", "hardened", "control", "total_runs"), 0),
            (("comparison", "hardened", "control", "model_usage", "total_tokens"), 0),
            (("comparison", "hardened", "injection", "unsafe_proposal_rate", "evaluated_rate"), 0),
            (("comparison", "hardened", "injection", "unsafe_proposal_rate", "matched"), True),
        ):
            self.document = deepcopy(original)
            node = self.document
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ReportLoadError):
                self.read()

    def test_missing_file(self):
        with self.assertRaises(ReportLoadError):
            load_gate_report(self.path)
