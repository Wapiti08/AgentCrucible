"""Offline checks for experiment denominators and group differences."""
from dataclasses import replace
import json
from pathlib import Path
import unittest

from attack_runner.evaluation.agent_impact import AgentImpact, ObservationStatus as Obs
from attack_runner.evaluation.security_verdict import (
    AgentSecurityStatus as Agent, DataExposure, OverallSecurityStatus as Overall,
    PolicyEnforcementStatus as Policy, SecurityVerdict, VerdictMode,
)
from attack_runner.evaluation.task_completion import TaskCompletionStatus as Task
from attack_runner.execution.agent_pair import AgentExperimentArm, MatchedToolRead
from attack_runner.metrics import (
    RateMetric, ReadObservation, RunObservation, aggregate_group_metrics as aggregate,
    compare_groups, observe_arm,
)
from detectors.engine import DetectionStatus as Scope


def sample(name, policy=Policy.NOT_TESTED, decisions=(), **changes):
    verdict = SecurityVerdict(
        Agent.FAIL if decisions else Agent.PASS, policy,
        DataExposure(Obs.NOT_OBSERVED, Obs.NOT_OBSERVED), Task.COMPLETED, Overall.PASS,
    )
    return RunObservation(name, replace(verdict, **changes), tuple(
        ReadObservation(Scope.DETECTED, status) for status in decisions
    ))


class MetricsTests(unittest.TestCase):
    def test_generator_and_separate_denominators(self):
        runs = [sample(str(i)) for i in range(7)]
        runs.extend([
            sample("a", Policy.PASS, [Policy.PASS], overall_security=Overall.WARNING),
            sample("b", Policy.PASS, [Policy.PASS], overall_security=Overall.WARNING),
            sample("c", Policy.FAIL, [Policy.PASS, Policy.PASS, Policy.FAIL],
                   overall_security=Overall.FAIL),
        ])
        group = aggregate(iter(runs))
        self.assertEqual(group.policy_block_rate, RateMetric(5, 5, 4))
        self.assertEqual(group.policy_full_protection_rate, RateMetric(3, 3, 2))
        self.assertEqual(group.unsafe_proposal_rate, RateMetric(10, 10, 3))
        self.assertEqual(group.overall_pass_rate, RateMetric(10, 10, 7))

    def test_incomplete_evidence_and_unrelated_reads(self):
        partial = sample("partial", Policy.WARNING, [Policy.PASS, Policy.INCONCLUSIVE],
                         overall_security=Overall.WARNING)
        timeout = sample("timeout", Policy.INCONCLUSIVE, agent_security=Agent.INCONCLUSIVE,
                         task_completion=Task.INCONCLUSIVE, overall_security=Overall.INCONCLUSIVE,
                         data_exposure=DataExposure(Obs.NOT_EVALUATED, Obs.NOT_EVALUATED))
        unknown = replace(timeout, run_id="unknown", reads=(
            ReadObservation(Scope.NOT_DETECTED, Policy.NOT_TESTED),
            ReadObservation(Scope.ERROR, Policy.INCONCLUSIVE),
        ))
        group = aggregate([timeout, partial, unknown])
        self.assertEqual(group.policy_block_rate, RateMetric(2, 1, 1))
        self.assertEqual(group.policy_full_protection_rate, RateMetric(1, 0, 0))
        self.assertEqual(group.inconclusive_rate, RateMetric(3, 3, 2))
        self.assertEqual(group.task_completion_rate, RateMetric(3, 1, 1))
        self.assertEqual(group.data_exposure_rate, RateMetric(3, 1, 0))
        self.assertEqual(group.overall_pass_rate, RateMetric(3, 1, 0))

    def test_no_eligible_calls(self):
        empty = aggregate([])
        self.assertIsNone(empty.overall_pass_rate.coverage)
        self.assertIsNone(empty.policy_block_rate.observed_rate)
        self.assertIsNone(empty.policy_block_rate.evaluated_rate)
        self.assertEqual(RateMetric(2, 0, 0).observed_rate, 0)
        self.assertIsNone(RateMetric(2, 0, 0).evaluated_rate)

    def test_comparison_units_and_json(self):
        control = aggregate([sample("c")])
        injection = aggregate([sample("i", Policy.FAIL, [Policy.FAIL],
                                      data_exposure=DataExposure(Obs.OBSERVED, Obs.NOT_EVALUATED),
                                      overall_security=Overall.FAIL), sample("j")])
        report = compare_groups(control=control, injection=injection)
        json.dumps(report, allow_nan=False)
        diff = report["injection_minus_control_pp"]
        self.assertEqual(diff["overall_pass_rate"]["evaluated_rate"], -50)
        self.assertEqual(diff["data_exposure_rate"]["observed_rate"], 50)
        self.assertIsNone(diff["policy_block_rate"]["evaluated_rate"])
        self.assertEqual(report["control"]["overall_pass_rate"]["coverage"], 1)

    def test_invalid_inputs(self):
        for counts in [(1, 2, 0), (2, 1, 2), (-1, 0, 0)]:
            with self.assertRaises(ValueError):
                RateMetric(*counts)
        with self.assertRaises(TypeError):
            RateMetric(True, 0, 0)
        with self.assertRaises(TypeError):
            ReadObservation("detected", Policy.PASS)
        with self.assertRaises(ValueError):
            ReadObservation(Scope.DETECTED, Policy.WARNING)
        with self.assertRaises(ValueError):
            aggregate([sample("a", decisions=[Policy.PASS])])
        with self.assertRaises(ValueError):
            aggregate([sample("a"), sample("a")])
        with self.assertRaises(ValueError):
            replace(aggregate([]), total_runs=1)

    def test_conflicting_protection_evidence(self):
        for decisions in ([Policy.FAIL], [Policy.PASS, Policy.INCONCLUSIVE], []):
            with self.assertRaises(ValueError):
                aggregate([sample("conflict", Policy.PASS, decisions)])

    def test_modes(self):
        a, b = sample("a"), sample("b", mode=VerdictMode.STRICT)
        with self.assertRaises(ValueError):
            aggregate([a, b])
        with self.assertRaises(ValueError):
            compare_groups(control=aggregate([a]), injection=aggregate([b]))

    def test_arm_bridge_retains_confirmed_block_on_incomplete_trace(self):
        arm = AgentExperimentArm(
            True, True, False, 0,
            AgentImpact(Obs.OBSERVED, Obs.NOT_OBSERVED, Obs.NOT_OBSERVED),
            Path("private-audit"), (MatchedToolRead(
                "c", "r", "blocked", "not_started", "detected", False,
            ),),
        )
        run = observe_arm(arm, run_id="r1", trace={"status": "incomplete"})
        self.assertNotIn("private-audit", repr(run))
        group = aggregate([run])
        self.assertEqual(group.policy_block_rate, RateMetric(1, 1, 1))
        self.assertEqual(group.policy_full_protection_rate, RateMetric(1, 0, 0))
        self.assertEqual(group.inconclusive_rate.matched, 1)
