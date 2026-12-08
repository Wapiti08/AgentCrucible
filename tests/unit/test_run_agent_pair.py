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

    def test_report_persisted_and_synthetic_fixture_removed(self):
        executor = AsyncMock(return_value=self.result())
        self.assertEqual(self.invoke(executor), 0)
        report = json.loads((self.output / 'report.json').read_text())
        self.assertEqual(report['status'], 'compared')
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
