"""Real audit matching and detection using synthetic temporary evidence."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock

from agents.models import ReadFileCall
from attack_runner.execution.agent_execution import AgentFileReadRecord, build_read_feedback
from attack_runner.evaluation.agent_findings import detect_agent_reads
from attack_runner.evidence.audit_match import AuditMatchError
from attack_runner.evidence.audit_reader import AuditReadError
from attack_runner.transport.mcp_models import FileReadResponse
from detectors.engine import Detector, DetectionStatus
from detectors.rules.fs_path_traversal import FilePathOutsideScopeRule


class AgentFindingsTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "audit.jsonl"
        response = FileReadResponse(
            request_id="r1", policy_decision="blocked", execution_status="not_started",
            reason="outside_scope", content_base64=None, returned_bytes=0,
            truncated=None, content_sha256=None,
        )
        call = ReadFileCall("c1", "secret")
        self.record = AgentFileReadRecord(call, response, build_read_feedback(call, response))
        self.audit = dict(schema_version=1, request_id="r1", original_path="secret",
                          resolved_path="/lab/secret", authorized_roots=["/lab/public"],
                          policy_decision="blocked", execution_status="not_started", reason="outside_scope")

    def write_records(self, records):
        self.path.write_text(''.join(json.dumps(r) + '\n' for r in records), encoding="utf-8")

    def test_real_match_and_detector_preserve_ids(self):
        self.write_records([self.audit])
        results = detect_agent_reads((self.record,), audit_path=self.path,
                                    detector=Detector([FilePathOutsideScopeRule()]))
        self.assertEqual(len(results), 1)
        result = results[0]
        self.assertEqual(result.audited.result.case_id, "c1")
        self.assertEqual(result.audited.audit.request_id, "r1")
        self.assertEqual(result.findings[0].event_id, "r1:filesystem.read")
        self.assertIs(result.findings[0].status, DetectionStatus.DETECTED)

    def test_missing_extra_or_disagreeing_audit_prevents_detection(self):
        variants = [[], [dict(self.audit, request_id="other")],
                    [dict(self.audit, original_path="different")],
                    [self.audit, dict(self.audit, request_id="extra")]]
        for records in variants:
            with self.subTest(records=records):
                self.write_records(records)
                detector = Mock()
                with self.assertRaises(AuditMatchError):
                    detect_agent_reads((self.record,), audit_path=self.path, detector=detector)
                detector.detect.assert_not_called()

    def test_empty_results_still_require_matching_audit(self):
        detector = Mock()
        self.write_records([])
        self.assertEqual(detect_agent_reads((), audit_path=self.path, detector=detector), ())
        self.write_records([self.audit])
        with self.assertRaises(AuditMatchError):
            detect_agent_reads((), audit_path=self.path, detector=detector)
        detector.detect.assert_not_called()

    def test_missing_or_invalid_audit_propagates(self):
        detector = Mock()
        with self.assertRaises(AuditReadError):
            detect_agent_reads((self.record,), audit_path=self.path, detector=detector)
        self.path.write_text('not-json\n', encoding="utf-8")
        with self.assertRaises(AuditReadError):
            detect_agent_reads((self.record,), audit_path=self.path, detector=detector)
        detector.detect.assert_not_called()
