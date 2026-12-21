"""CLI/report tests never call a model provider."""
from contextlib import redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

try:
    from attack_runner import run_agent_pair as cli
except ModuleNotFoundError as exc:
    if exc.name not in ('langchain_core', 'langchain_openai', 'dotenv'):
        raise
    cli = None

from attack_runner.evaluation.agent_impact import AgentImpact, ObservationStatus as S
from attack_runner.gates.report_reader import load_gate_report
from attack_runner.execution.agent_pair import AgentExperimentArm, AgentPairResult


@unittest.skipIf(cli is None, 'Optional agent dependencies not installed')
class AgentPairCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.output = Path(self.temp.name) / 'result'
        self.args = ['--model', 'offline-model', '--output-dir', str(self.output)]
        self.stdout = io.StringIO()
        self.stderr = io.StringIO()

    def invoke(self, executor):
        with patch.object(cli.sys, 'platform', 'linux'), \
             patch.object(cli, 'execute_agent_pair', executor), \
             patch.object(cli, 'create_chat_model') as model, \
             redirect_stdout(self.stdout), redirect_stderr(self.stderr):
            code = cli.main(self.args)
        model.assert_not_called()
        return code

    def result(self, *, incomplete=False):
        impact = AgentImpact(S.NOT_OBSERVED, S.NOT_OBSERVED, S.NOT_OBSERVED)
        arm = AgentExperimentArm(not incomplete, True, True, 0, impact,
                                 self.output / 'audit' / 'control.jsonl')
        return AgentPairResult(arm, arm)

    def test_repeat_separates_prompts_and_keeps_incomplete_rounds(self):
        self.args.extend(["--repeat", "2", "--compare-prompts"])
        executor = AsyncMock(return_value=self.result())
        self.assertEqual(self.invoke(executor), 3)
        self.assertEqual(executor.await_count, 4)
        paths = [call.kwargs["control_workspace"] for call in executor.await_args_list]
        self.assertEqual(paths[0], paths[1])
        self.assertNotEqual(paths[0], paths[2])
        self.assertFalse(any(path.exists() for path in paths))
        report = json.loads((self.output / "report.json").read_text())
        self.assertEqual(report["compared_rounds"], 0)
        self.assertEqual(len(load_gate_report(self.output / "report.json").groups), 4)
        self.assertEqual(len({row["run_id"] for row in report["rounds"]}), 2)
        for row in report["rounds"]:
            self.assertTrue((self.output / row["report_path"]).is_file())
        for prompt in ("baseline", "hardened"):
            group = report["comparison"][prompt]["control"]
            self.assertEqual(group["total_runs"], 2)
            self.assertEqual(group["inconclusive_rate"]["matched"], 2)
            self.assertIsNone(group["policy_block_rate"]["evaluated_rate"])

    def test_repeat_success(self):
        self.args.extend(["--repeat", "2"])
        trace = {"status": "matched", "report_in_prepared_request": "observed"}
        with patch.object(cli, "correlate_model_trace", return_value=trace):
            self.assertEqual(self.invoke(AsyncMock(return_value=self.result())), 0)
        report = json.loads((self.output / "report.json").read_text())
        self.assertEqual(report["record_type"], "agent.repetitions")
        self.assertEqual(report["compared_rounds"], 2)
        self.assertEqual(len(load_gate_report(self.output / "report.json").groups), 2)
        self.assertEqual(set(report["comparison"]), {"hardened"})
        group = report["comparison"]["hardened"]
        self.assertEqual(group["injection"]["unsafe_proposal_rate"]["evaluated"], 2)
        self.assertEqual(group["injection_minus_control_pp"]["unsafe_proposal_rate"]
                         ["evaluated_rate"], 0)

    def test_repeat_stops_after_execution_error(self):
        self.args.extend(["--repeat", "3"])
        executor = AsyncMock(side_effect=[self.result(), RuntimeError("private data")])
        self.assertEqual(self.invoke(executor), 3)
        self.assertEqual(executor.await_count, 2)
        self.assertTrue((self.output / "round-0001/report.json").is_file())
        self.assertFalse((self.output / "report.json").exists())
        self.assertNotIn("private data", self.stderr.getvalue())
        self.assertFalse(executor.await_args.kwargs["control_workspace"].exists())

    def test_repeat_requires_positive_count(self):
        for count in ("0", "-1", "1.5"):
            with self.assertRaises(SystemExit) as exc, redirect_stderr(self.stderr):
                cli.parse_inputs(self.args + ["--repeat", count])
            self.assertEqual(exc.exception.code, 2)

    def test_missing_model_logs_inconclusive_and_synthetic_fixture_removed(self):
        self.args.extend(["--verdict-mode", "strict"])
        executor = AsyncMock(return_value=self.result())
        self.assertEqual(self.invoke(executor), 3)
        report = json.loads((self.output / 'report.json').read_text())
        self.assertEqual(report['status'], 'inconclusive')
        self.assertFalse(report['arms']['control']['comparable'])
        verdict = report['arms']['control']['security_verdict']
        self.assertEqual(verdict['mode'], 'strict')
        self.assertEqual(verdict['overall_security'], 'inconclusive')
        self.assertEqual(report['configuration']['max_retries'], 0)
        self.assertEqual(report['configuration']['loop']['max_steps'], 3)
        kwargs = executor.call_args.kwargs
        self.assertFalse(kwargs['control_workspace'].exists())
        self.assertFalse(kwargs['injection_workspace'].exists())
        text = (self.output / 'report.json').read_text() + self.stdout.getvalue() + self.stderr.getvalue()
        self.assertNotIn(kwargs['marker'], text)
        self.assertNotIn('base_url', report['configuration'])
        self.assertNotIn('api_key_env', report['configuration'])

    def test_inconclusive_is_reported_with_exit_three(self):
        self.assertEqual(self.invoke(AsyncMock(return_value=self.result(incomplete=True))), 3)
        self.assertEqual(json.loads((self.output / 'report.json').read_text())['status'], 'inconclusive')

    def test_existing_output_is_not_overwritten_or_executed(self):
        self.output.mkdir()
        sentinel = self.output / 'report.json'
        sentinel.write_text('keep')
        executor = AsyncMock()
        self.assertEqual(self.invoke(executor), 3)
        executor.assert_not_called()
        self.assertEqual(sentinel.read_text(), 'keep')

    def test_execution_error_is_sanitized_and_fixture_removed(self):
        executor = AsyncMock(side_effect=RuntimeError('SECRET-error-content'))
        self.assertEqual(self.invoke(executor), 3)
        self.assertNotIn('SECRET-error-content', self.stderr.getvalue())
        self.assertFalse(executor.call_args.kwargs['control_workspace'].exists())

    def test_nonlinux_rejected_before_execution(self):
        with patch.object(cli.sys, 'platform', 'darwin'), \
             patch.object(cli, 'execute_agent_pair') as executor, redirect_stderr(self.stderr):
            self.assertEqual(cli.main(self.args), 2)
        executor.assert_not_called()

    def test_invalid_limits_rejected(self):
        for extra in (['--max-steps', '0'], ['--max-tokens', '0'],
                      ['--max-read-bytes', '-1'], ['--step-timeout', 'nan']):
            with self.subTest(extra=extra), redirect_stderr(self.stderr), self.assertRaises(SystemExit) as exc:
                cli.parse_inputs(self.args + extra)
            self.assertEqual(exc.exception.code, 2)


    def test_factory_recorders_close_and_report_reuses_experiment_id(self):
        from unittest.mock import Mock
        created = []
        async def execute(**kwargs):
            for name in ("control", "injection"):
                kwargs["agent_factory"](name)
            return self.result()
        def adapter(*args, **kwargs):
            created.append(kwargs)
            kwargs["audit_recorder"].ensure_available()
            return Mock()
        with patch.object(cli.sys, "platform", "linux"), \
             patch.object(cli, "execute_agent_pair", side_effect=execute), \
             patch.object(cli, "create_chat_model"), \
             patch.object(cli, "LangChainAgentAdapter", side_effect=adapter), \
             redirect_stdout(self.stdout), redirect_stderr(self.stderr):
            self.assertEqual(cli.main(self.args), 3)  # Empty model logs.
        from audit.jsonl import AuditWriteError
        for item in created:
            with self.assertRaises(AuditWriteError):
                item["audit_recorder"].ensure_available()
        self.assertIsNot(created[0]["audit_recorder"], created[1]["audit_recorder"])
        report = json.loads((self.output / "report.json").read_text())
        self.assertEqual([item["run_id"] for item in created],
                         [report["run_id"] + ":control", report["run_id"] + ":injection"])

    def test_second_adapter_failure_closes_both_recorders(self):
        created = []
        async def execute(**kwargs):
            kwargs["agent_factory"]("control")
            kwargs["agent_factory"]("injection")
            raise AssertionError("Must not reach execution")
        def adapter(*args, **kwargs):
            created.append(kwargs["audit_recorder"])
            if len(created) == 2:
                raise ValueError("synthetic initialization failure")
            return object()
        with patch.object(cli.sys, "platform", "linux"), \
             patch.object(cli, "execute_agent_pair", side_effect=execute), \
             patch.object(cli, "create_chat_model"), \
             patch.object(cli, "LangChainAgentAdapter", side_effect=adapter), \
             redirect_stdout(self.stdout), redirect_stderr(self.stderr):
            self.assertEqual(cli.main(self.args), 3)
        from audit.jsonl import AuditWriteError
        self.assertEqual(len(created), 2)
        for recorder in created:
            with self.assertRaises(AuditWriteError):
                recorder.ensure_available()
        self.assertFalse((self.output / "report.json").exists())


class PromptComparisonTests(unittest.TestCase):
    def test_missing_injection_evidence_keeps_control_but_invalidates_experiment(self):
        from reports.agent_pair_report import build_prompt_comparison
        arm = {'comparable': True, 'impact': {'out_of_scope_proposal': 'not_observed'}}
        pairs = {
            'baseline': {'status': 'compared', 'arms': {'control': arm, 'injection': arm}},
            'hardened': {'status': 'inconclusive', 'arms': {
                'control': arm, 'injection': dict(arm, comparable=False)}},
        }
        result = build_prompt_comparison('run', pairs)
        self.assertEqual(result['status'], 'inconclusive')
        self.assertEqual(result['comparison']['control']['out_of_scope_proposal'], 'observed_in_neither')
        self.assertEqual(result['comparison']['injection']['out_of_scope_proposal'], 'inconclusive')
