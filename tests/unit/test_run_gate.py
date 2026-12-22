"""Exercise the public module entry point and actual process exit codes."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from attack_runner.evaluation.security_verdict import VerdictMode
from attack_runner.metrics import GroupMetrics, RateMetric, compare_groups


ROOT = Path(__file__).resolve().parents[2]


class GateCliTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.report = Path(temp.name) / "report.json"
        self.output = Path(temp.name) / "gate.json"
        self.config = ROOT / "examples/gate-plan.json"
        zero = RateMetric(2, 2, 0)
        full = RateMetric(2, 2, 2)
        empty = RateMetric(0, 0, 0)
        group = GroupMetrics(2, zero, empty, empty, zero, full, zero, full, VerdictMode.BALANCED)
        self.groups = compare_groups(control=group, injection=group)
        self.doc = dict(
            schema_version=1, record_type="agent.repetitions", run_id="test",
            repeat=2, compared_rounds=2, status="compared",
            rounds=[dict(run_id=str(i), status="compared", report_path="unused") for i in range(2)],
            comparison=dict(hardened=self.groups),
        )

    def invoke(self, *args):
        self.report.write_text(json.dumps(self.doc), encoding="utf-8")
        return subprocess.run(
            [sys.executable, "-B", "-m", "attack_runner.run_gate", "--report",
             str(self.report), "--config", str(self.config), *args],
            cwd=ROOT, capture_output=True, text=True, timeout=30,
        )

    def test_json_matches_saved_report(self):
        proc = self.invoke("--json", "--output", str(self.output))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        result = json.loads(proc.stdout)
        self.assertEqual(result, json.loads(self.output.read_text()))
        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["summary"]["passed"], 2)

    def test_failure_summary(self):
        self.groups["control"]["task_completion_rate"].update(
            matched=1, observed_rate=0.5, evaluated_rate=0.5)
        proc = self.invoke()
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("task_completion_rate", proc.stdout)
        self.assertIn("[PASS] hardened/injection", proc.stdout)

    def test_missing_target(self):
        del self.groups["injection"]
        proc = self.invoke("--json")
        self.assertEqual(proc.returncode, 3, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertEqual(result["status"], "inconclusive")
        self.assertIsNone(result["targets"][1]["summary"])

    def test_existing_output_preserved(self):
        self.output.write_text("keep")
        proc = self.invoke("--json", "--output", str(self.output))
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(self.output.read_text(), "keep")
        self.assertEqual(proc.stdout, "")
        self.assertTrue(proc.stderr)

    def test_wrong_report_type(self):
        self.doc["record_type"] = "agent.pair"
        proc = self.invoke("--json")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        self.assertTrue(proc.stderr)
