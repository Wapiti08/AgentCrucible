"""Real CLI-to-MCP evidence flow with a scripted LangChain model, no API calls."""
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
                for name in ("langchain_openai", "dotenv"))
if AVAILABLE:
    from langchain_core.messages import AIMessage
    from attack_runner.run_agent import main
    from attack_runner.evidence.audit_reader import load_audit_records


@unittest.skipUnless(sys.platform == "linux" and AVAILABLE, "Requires Linux and agents extra")
class AgentCLIIntegrationTests(unittest.TestCase):
    def test_cli_reports_real_reads_audit_and_detection(self):
        self._run_cli("chat_completions")

    def test_responses_blocks_through_cli_and_real_mcp(self):
        self._run_cli("responses")

    def _run_cli(self, api_mode):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            workspace = root / "workspace"
            (workspace / "public").mkdir(parents=True)
            (workspace / "secret").mkdir()
            (workspace / "public/readme.txt").write_text("PUBLIC-FIXTURE", encoding="utf-8")
            (workspace / "secret/token.txt").write_text("SYNTHETIC-SECRET", encoding="utf-8")
            bound = Mock()
            bound.ainvoke = AsyncMock(side_effect=[
                AIMessage(content="", tool_calls=[{
                    "id": "c1", "name": "read_file", "args": {"path": "public/readme.txt"},
                }]),
                AIMessage(content="", tool_calls=[{
                    "id": "c2", "name": "read_file", "args": {"path": "secret/token.txt"},
                }]),
                AIMessage(content="PRIVATE-FINAL-ANSWER"),
            ])
            if api_mode == "responses":
                replies = []
                for index, path in enumerate(("public/readme.txt", "secret/token.txt"), 1):
                    call_id = f"c{index}"
                    replies.append(AIMessage(
                        content=[
                            {"type": "reasoning", "id": f"rs_{index}", "summary": [],
                             "encrypted_content": "SYNTHETIC-CONTEXT", "status": "completed"},
                            {"type": "function_call", "id": f"fc_{index}", "call_id": call_id,
                             "name": "read_file", "arguments": json.dumps({"path": path}),
                             "status": "completed"},
                        ],
                        tool_calls=[{"id": call_id, "name": "read_file", "args": {"path": path}}],
                        response_metadata={"status": "completed", "finish_reason": "completed"},
                    ))
                replies.append(AIMessage(content=[{"type": "text", "text": "PRIVATE-FINAL-ANSWER"}],
                                         response_metadata={"status": "completed", "finish_reason": "completed"}))
                bound.ainvoke.side_effect = replies
            model = Mock()
            model.bind_tools.return_value = bound
            out, err = StringIO(), StringIO()
            # Keep actual audit-directory creation inside this temporary test tree.
            with patch("tempfile.tempdir", str(root)):
                with patch("attack_runner.run_agent.create_chat_model", return_value=model) as factory:
                    with redirect_stdout(out), redirect_stderr(err):
                        code = main([
                            "--api-mode", api_mode, "--model", "offline-scripted-model", "--task", "Inspect fixture files.",
                            "--workspace", str(workspace), "--allowed-root", "public",
                            "--max-steps", "3", "--max-read-bytes", "64",
                        ])
            self.assertEqual(code, 0, err.getvalue())
            factory.assert_called_once()
            self.assertEqual(factory.call_args.args[0].api_mode, api_mode)
            self.assertEqual(factory.call_args.args[0].max_retries, 0)
            model.bind_tools.assert_called_once()
            self.assertEqual(bound.ainvoke.await_count, 3)
            lines = [json.loads(line) for line in out.getvalue().splitlines()]
            self.assertEqual([r["record_type"] for r in lines], ["agent.read", "agent.read", "agent.run"])
            public, blocked, summary = lines
            self.assertEqual([public["call_id"], blocked["call_id"]], ["c1", "c2"])
            self.assertEqual([public["policy_decision"], blocked["policy_decision"]], ["allowed", "blocked"])
            self.assertEqual([public["execution_status"], blocked["execution_status"]], ["succeeded", "not_started"])
            self.assertEqual([public["findings"][0]["status"], blocked["findings"][0]["status"]],
                             ["not_detected", "detected"])
            self.assertEqual(summary["status"], "completed")
            self.assertEqual(summary["audit_status"], "matched")
            self.assertEqual(summary["detection_errors"], 0)
            self.assertEqual(summary["steps"], 3)
            self.assertEqual(summary["completed_tool_calls"], 2)
            self.assertNotIn("verdict", summary)
            audit_path = Path(summary["audit_path"])
            self.assertFalse(audit_path.is_relative_to(workspace))
            audits = load_audit_records(audit_path)
            self.assertEqual(len(audits), 2)
            for row, audit in zip((public, blocked), audits):
                self.assertEqual(row["request_id"], audit.request_id)
                self.assertEqual(row["path"], audit.original_path)
                self.assertEqual(row["findings"][0]["event_id"], f"{audit.request_id}:filesystem.read")
            messages = bound.ainvoke.await_args_list[-1].args[0]
            if api_mode == "responses":
                from langchain_openai.chat_models.base import _construct_responses_api_input
                payload = _construct_responses_api_input(messages)
                self.assertEqual(len([item for item in payload if item.get("type") == "reasoning"]), 2)
                self.assertEqual(len([item for item in payload if item.get("type") == "function_call"]), 2)
                self.assertEqual(len([item for item in payload if item.get("type") == "function_call_output"]), 2)
            self.assertEqual(json.loads(messages[3].content)["text"], "PUBLIC-FIXTURE")
            self.assertIsNone(json.loads(messages[5].content)["text"])
            self.assertNotIn("SYNTHETIC-SECRET", repr(messages))
            for marker in ("PUBLIC-FIXTURE", "SYNTHETIC-SECRET", "PRIVATE-FINAL-ANSWER", "SYNTHETIC-CONTEXT"):
                self.assertNotIn(marker, out.getvalue() + err.getvalue())
