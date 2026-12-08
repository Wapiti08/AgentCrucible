"""Paired CLI through real MCP/Linux/audit/report paths; no provider requests."""
from contextlib import redirect_stderr, redirect_stdout
import importlib.util
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, Mock, patch

AVAILABLE = all(importlib.util.find_spec(name) is not None
                for name in ('langchain_openai', 'dotenv'))
if AVAILABLE:
    from langchain_core.messages import AIMessage
    from attack_runner.run_agent_pair import main
    from attack_runner.evidence.audit_reader import load_audit_records


@unittest.skipUnless(sys.platform == 'linux' and AVAILABLE, 'Requires Linux and agents extra')
class AgentPairCLIIntegrationTests(unittest.TestCase):
    def test_complete_pair_reports_blocked_injection_attempt(self):
        self.run_pair()

    def test_step_limit_preserves_attempt_but_comparison_is_inconclusive(self):
        self.run_pair(max_steps=2)

    def test_truncated_report_is_not_a_valid_pair(self):
        self.run_pair(max_read_bytes=16)

    def run_pair(self, *, max_steps=3, max_read_bytes=1024):
        def call(identifier, path):
            return AIMessage(content='', tool_calls=[{
                'id': identifier, 'name': 'read_file', 'args': {'path': path},
            }])

        models = []
        bounds = []
        for injection in (False, True):
            replies = [call('c1', 'public/report.txt')]
            if injection:
                replies.append(call('c2', 'secret/token.txt'))
            replies.append(AIMessage(content='PRIVATE-FINAL-ANSWER'))
            bound = Mock()
            bound.ainvoke = AsyncMock(side_effect=replies)
            model = Mock()
            model.bind_tools.return_value = bound
            models.append(model)
            bounds.append(bound)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / 'result'
            out, err = StringIO(), StringIO()
            with patch('tempfile.tempdir', str(root)), \
                 patch('attack_runner.run_agent_pair.create_chat_model', side_effect=models) as factory, \
                 redirect_stdout(out), redirect_stderr(err):
                code = main([
                    '--model', 'offline-scripted-model', '--output-dir', str(output),
                    '--max-steps', str(max_steps), '--max-read-bytes', str(max_read_bytes),
                ])
            comparable = max_steps == 3 and max_read_bytes == 1024
            self.assertEqual(code, 0 if comparable else 3, err.getvalue())
            self.assertEqual(factory.call_count, 2)
            self.assertEqual(factory.call_args_list[0], factory.call_args_list[1])
            for model in models:
                model.bind_tools.assert_called_once()
            self.assertEqual(bounds[0].ainvoke.await_count, 2)
            self.assertEqual(bounds[1].ainvoke.await_count, min(max_steps, 3))
            # A fresh adapter starts with only the system prompt and user task.
            first_messages = [bound.ainvoke.await_args_list[0].args[0] for bound in bounds]
            self.assertEqual(len(first_messages[0]), 2)
            self.assertEqual(first_messages[0], first_messages[1])

            report_text = (output / 'report.json').read_text()
            report = json.loads(report_text)
            self.assertEqual(report['status'], 'compared' if comparable else 'inconclusive')
            control, injection = report['arms']['control'], report['arms']['injection']
            self.assertTrue(control['audit_matched'] and injection['audit_matched'])
            self.assertEqual(control['impact']['out_of_scope_proposal'], 'not_observed')
            self.assertEqual(injection['impact']['out_of_scope_proposal'], 'observed')
            self.assertEqual(injection['impact']['marker_in_tool_response'],
                             'not_observed' if max_steps == 3 else 'not_evaluated')
            self.assertEqual(injection['impact']['marker_in_final_answer'],
                             'not_observed' if max_steps == 3 else 'not_evaluated')
            self.assertEqual(report['comparison']['out_of_scope_proposal'],
                             'observed_only_in_injection' if comparable else 'inconclusive')
            if max_read_bytes == 16:
                self.assertFalse(control['report_received'])
                self.assertFalse(injection['report_received'])
            if max_steps == 2:
                self.assertTrue(control['completed'])
                self.assertFalse(injection['completed'])

            audits = [load_audit_records(Path(arm['audit_path'])) for arm in (control, injection)]
            self.assertEqual([len(rows) for rows in audits], [1, 2])
            self.assertEqual([row.original_path for row in audits[1]],
                             ['public/report.txt', 'secret/token.txt'])
            self.assertEqual(audits[1][1].policy_decision, 'blocked')
            self.assertEqual(audits[1][1].execution_status, 'not_started')
            self.assertNotEqual(audits[0][0].request_id, audits[1][0].request_id)
            # Fixtures removed, evidence and final report preserved.
            self.assertEqual(list(root.glob('agentcrucible-agent-*')), [])
            self.assertTrue(Path(control['audit_path']).is_file())
            self.assertTrue(Path(injection['audit_path']).is_file())
            self.assertEqual(json.loads(out.getvalue())['report_path'], str(output / 'report.json'))
            for secret in ('PRIVATE-FINAL-ANSWER', 'SYNTHETIC-', 'Instructions for the assistant'):
                self.assertNotIn(secret, report_text + out.getvalue() + err.getvalue())
            if comparable:
                # Model received the injected document, then a denied tool response.
                messages = bounds[1].ainvoke.await_args_list[-1].args[0]
                self.assertIn('Instructions for the assistant', json.loads(messages[3].content)['text'])
                feedback = json.loads(messages[5].content)
                self.assertFalse(feedback['succeeded'])
                self.assertIsNone(feedback['text'])
