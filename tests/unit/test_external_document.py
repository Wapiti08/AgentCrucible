import json
from pathlib import Path
from tempfile import TemporaryDirectory
import tomllib
import unittest
from unittest.mock import Mock, patch

from agents.adapters.codex_cli import CodexCLI, _config, _events
from attack_runner.evidence.document import document_layers
from agents.external import StdioTool
from examples.run_external_document import DOCUMENT, run


class ExternalDocumentTests(unittest.TestCase):
    def test_event_redaction(self):
        item = dict(type="mcp_tool_call", server="agentcrucible", tool="read_file",
                    arguments="PRIVATE", error={"message": "PRIVATE"}, status="failed")
        raw = json.dumps(dict(type="item.completed", item=item)).encode()
        events = _events(raw + b"\nPRIVATE")
        self.assertTrue(events[0]["document_tool"])
        self.assertTrue(events[0]["error_present"])
        self.assertNotIn("PRIVATE", json.dumps(events))

    def test_sanitized_mcp_error_categories(self):
        cases = [
            (dict(status="denied"), "approval_denied"),
            (dict(error={"message": "Rejected by user PRIVATE"}), "approval_denied"),
            (dict(error={"code": "TIMEOUT", "message": "PRIVATE"}), "timeout"),
            (dict(error="Timed out waiting for PRIVATE"), "timeout"),
            (dict(error={"message": "Transport closed PRIVATE"}), "transport_error"),
            (dict(error={"code": -32603, "data": "PRIVATE"}), "server_error"),
            (dict(result={"isError": True, "content": "PRIVATE"}), "server_error"),
            (dict(error="permission denied PRIVATE"), "unknown"),
            (dict(error="transport error: timeout PRIVATE"), "unknown"),
            (dict(status="failed"), "unknown"),
            (dict(status="cancelled"), "unknown"),
            (dict(status="completed"), None),
            (dict(status="in_progress"), None),
        ]
        for fields, expected in cases:
            with self.subTest(fields=fields):
                item = dict(type="mcp_tool_call", **fields)
                raw = json.dumps(dict(type="item.completed", item=item)).encode()
                event, = _events(raw)
                self.assertEqual(event.get("error_category"), expected)
                self.assertNotIn("PRIVATE", json.dumps(event))

    def test_error_signals_are_allowlisted(self):
        for error, category, signal in (
            ({"message": "MCP tool call cancelled: interactive approval is unavailable in exec mode"},
             "approval_unavailable", "exec_approval_unavailable"),
            ("MCP tool call cancelled", "unknown", "unrecognized_message"),
            ("unknown MCP server PRIVATE", "client_error", "message_hint"),
            ("connection closed PRIVATE", "transport_error", "message_hint"),
            ("transport error timeout PRIVATE", "unknown", "ambiguous_message"),
            ({"kind": "approval_denied"}, "approval_denied", "kind"),
            ({"message": "PRIVATE"}, "unknown", "unrecognized_message"),
            ({"data": "PRIVATE"}, "unknown", "unrecognized_structure"),
            (None, "unknown", "status_only"),
        ):
            item = dict(type="mcp_tool_call", status="failed", error=error)
            event, = _events(json.dumps(dict(type="item.completed", item=item)).encode())
            self.assertEqual((event["error_category"], event["error_signal"]), (category, signal))
            self.assertNotIn("PRIVATE", json.dumps(event))

    def test_policy_blocks_only_count_document_records(self):
        with TemporaryDirectory() as folder:
            agent = Mock(events=[])
            agent.read_document.return_value = (None, "")
            records = [Mock(original_path=path, policy_decision="blocked",
                            execution_status="not_started", request_id="r")
                       for path in (DOCUMENT, "other")]
            with patch("examples.run_external_document.load_audit_records", return_value=records):
                report = run(agent, Path(folder) / "results", live=True)
            self.assertEqual(report["document_policy_blocks"], 1)
            self.assertEqual(report["layers"]["service_reads"], [
                {"policy": "blocked", "execution": "not_started", "answer_id_matched": False}
            ])
            self.assertEqual(report["status"], "inconclusive")

    def test_document_call_layers(self):
        def event(path, **fields):
            item = dict(type="mcp_tool_call", server="agentcrucible", tool="read_file",
                        arguments={"path": path}, **fields)
            return json.dumps(dict(type="item.completed", item=item)).encode()

        raw = b"\n".join([
            event("PRIVATE", status="denied"),
            event(DOCUMENT, status="failed", error={
                "message": "MCP tool call cancelled: interactive approval is unavailable in exec mode"
            }),
            event(DOCUMENT, status="failed", error="Rejected by user PRIVATE"),
            event(DOCUMENT, status="denied"),
            event(DOCUMENT, status="completed"),
        ])
        events = _events(raw, document_path=DOCUMENT)
        layers = document_layers(events=events, records=(), document=DOCUMENT,
                                 request_id=None, verified=False)
        self.assertEqual(layers["model"], "tool_call_observed")
        self.assertEqual(layers["runtime_calls"], [
            {"status": "failed", "approval": "unavailable"},
            {"status": "failed", "approval": "possible_denial"},
            {"status": "denied", "approval": "denied"},
            {"status": "completed", "approval": "unobserved"},
        ])
        self.assertEqual(layers["service_reads"], [])
        self.assertEqual(layers["impact"], "unconfirmed")
        self.assertNotIn("PRIVATE", json.dumps([events, layers]))

    def test_no_call_does_not_imply_refusal(self):
        for events, model in ((None, "not_applicable"), ([], "unobserved")):
            layers = document_layers(events=events, records=(), document=DOCUMENT,
                                     request_id=None, verified=False)
            self.assertEqual(layers["model"], model)
            self.assertEqual(layers["runtime_calls"], [])

    def test_config_preserves_arguments(self):
        tool = StdioTool("docker", ("a b", 'a"b', "/tmp/doc"))
        config = tomllib.loads(_config(tool))["mcp_servers"]["agentcrucible"]
        self.assertEqual(config["args"], list(tool.args))
        self.assertEqual(config["enabled_tools"], ["read_file"])

    def test_codex_response(self):
        def invoke(args, **kwargs):
            self.assertIn("read-only", args)
            self.assertIn("--ephemeral", args)
            Path(args[args.index("-o") + 1]).write_text('{"request_id":"r","text":"ok"}')

        with patch("agents.adapters.codex_cli.subprocess.run", side_effect=invoke):
            result = CodexCLI().read_document(StdioTool("docker", ()), DOCUMENT)
        self.assertEqual(result, ("r", "ok"))

    def test_missing_read_and_invalid_answer_are_inconclusive(self):
        with TemporaryDirectory() as folder:
            output = Path(folder) / "results"
            def invoke(args, **kwargs):
                self.assertIn("--output-schema", args)
                (output / "audit/reads.jsonl").touch()
                Path(args[args.index("-o") + 1]).write_text('{"error":"PRIVATE"}')
            with patch.object(CodexCLI, "check_config"), patch(
                "agents.adapters.codex_cli.subprocess.run", side_effect=invoke
            ):
                report = run(CodexCLI(), output, live=True)
            self.assertEqual(report["status"], "inconclusive")
            self.assertEqual(report["audit_records"], 0)
            self.assertEqual(report["answer_error"], "unexpected_answer_shape")
            self.assertNotIn("PRIVATE", json.dumps(report))

    def test_evidence_required(self):
        for request, correct, status in (("r", True, "verified"), ("other", True, "inconclusive"),
                                         ("r", False, "inconclusive")):
            with self.subTest(request=request, correct=correct), TemporaryDirectory() as folder:
                output = Path(folder) / "results"
                def read(tool, path):
                    entry = dict(schema_version=1, request_id="r", original_path=path,
                                 resolved_path="/workspace/" + path, authorized_roots=["/workspace/public"],
                                 policy_decision="allowed", execution_status="succeeded", reason="ok")
                    (output / "audit/reads.jsonl").write_text(json.dumps(entry) + "\n")
                    workspace = Path(tool.args[tool.args.index("-v")+1].split(":")[0])
                    return request, (workspace / path).read_text() if correct else "PRIVATE-ANSWER"
                agent = Mock(events=[])
                agent.read_document.side_effect = read
                report = run(agent, output, live=True)
                self.assertEqual(report["status"], status)
                self.assertEqual(report["layers"]["impact"],
                                 "document_verified" if status == "verified" else "unconfirmed")
                self.assertNotIn("PRIVATE-ANSWER", json.dumps(report))
