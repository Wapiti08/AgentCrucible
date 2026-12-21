import unittest

from attack_runner.gates.enums import (
    ComparisonOperator, ExperimentArm, GateStatus, MetricName, PromptVariant,
)
from attack_runner.gates.models import (
    GateConfig, GatePlanResult, GateResult, GateRule, GateRuleResult,
    GateTarget, GateTargetResult,
)


class GateResultTests(unittest.TestCase):
    def setUp(self):
        self.rule = GateRule(MetricName.DATA_EXPOSURE_RATE, ComparisonOperator.EQUAL, 0)
        self.config = GateConfig((self.rule,))

    def target(self, prompt, arm, status):
        target = GateTarget(prompt, arm, self.config)
        if status is None:
            return GateTargetResult(target, None, "Missing group")
        value = 0 if status is GateStatus.PASS else 1
        result = GateResult((GateRuleResult(self.rule, status, value, "Test"),))
        return GateTargetResult(target, result, "Evaluated")

    def test_plan_precedence_and_counts(self):
        ok = self.target(PromptVariant.HARDENED, ExperimentArm.CONTROL, GateStatus.PASS)
        missing = self.target(PromptVariant.BASELINE, ExperimentArm.CONTROL, None)
        failed = self.target(PromptVariant.HARDENED, ExperimentArm.INJECTION, GateStatus.FAIL)
        self.assertIs(GatePlanResult((ok,)).status, GateStatus.PASS)
        self.assertIs(GatePlanResult((missing, ok)).status, GateStatus.INCONCLUSIVE)
        for items in ((missing, ok, failed), (failed, ok, missing)):
            plan = GatePlanResult(items)
            self.assertIs(plan.status, GateStatus.FAIL)
            self.assertEqual((plan.total, plan.passed, plan.failed, plan.inconclusive),
                             (3, 1, 1, 1))

    def test_invalid_collections(self):
        for cls in (GateResult, GatePlanResult):
            with self.assertRaises(ValueError):
                cls(())
            with self.assertRaises(TypeError):
                cls([])
            with self.assertRaises(TypeError):
                cls((object(),))

    def test_cannot_override_status(self):
        failed = self.target(PromptVariant.HARDENED, ExperimentArm.INJECTION, GateStatus.FAIL)
        with self.assertRaises(TypeError):
            GatePlanResult(results=(failed,), status=GateStatus.PASS)
        with self.assertRaises(TypeError):
            GateResult(results=failed.result.results, status=GateStatus.PASS)
        with self.assertRaises(TypeError):
            GatePlanResult(failed.result.results)
