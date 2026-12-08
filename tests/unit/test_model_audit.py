"""Model audit contracts and shared JSONL persistence, without model calls."""
import json
from hashlib import sha256
from pathlib import Path
import tempfile
import unittest

from agents.audit import (
    ToolMessageFingerprint, ToolFeedbackPrepared, RequestToolMessage,
    ModelRequestPrepared, fingerprint_tool_message, serialize_model_audit_event,
)
from audit.jsonl import AuditWriteError, JsonlAuditWriter


class ModelAuditTests(unittest.TestCase):
    def test_fingerprint_uses_utf8_bytes_including_empty_content(self):
        for content in ('', '合成文本\nexample'):
            with self.subTest(content=content):
                fingerprint = fingerprint_tool_message('call-1', content)
                self.assertEqual(fingerprint.content_bytes, len(content.encode('utf-8')))
                self.assertEqual(fingerprint.content_sha256, sha256(content.encode('utf-8')).hexdigest())

    def test_invalid_fingerprint_fields(self):
        for call, size, digest in (('', 0, 'a'*64), ('c', True, 'a'*64),
                                   ('c', -1, 'a'*64), ('c', 0, 'A'*64), ('c', 0, 'a'*63)):
            with self.subTest(call=call, size=size, digest=digest), self.assertRaises((TypeError, ValueError)):
                ToolMessageFingerprint(call, size, digest)

    def test_request_validation_rejects_wrong_fields_and_duplicates(self):
        fingerprint = fingerprint_tool_message('c', 'content')
        message = RequestToolMessage(3, fingerprint)
        for messages in ([message], (None,), (message, message),
                         (message, RequestToolMessage(5, fingerprint)),
                         (message, RequestToolMessage(3, fingerprint_tool_message('other', 'content')))):
            with self.subTest(messages=messages), self.assertRaises((TypeError, ValueError)):
                ModelRequestPrepared('run', 'request', 2, messages)
        for index in (-1, True):
            with self.assertRaises((TypeError, ValueError)):
                RequestToolMessage(index, fingerprint)
        for run, request, step in (('', 'q', 1), ('r', '', 1), ('r', 'q', True), ('r', 'q', 0)):
            with self.assertRaises((TypeError, ValueError)):
                ModelRequestPrepared(run, request, step, ())

    def test_fixed_event_metadata_cannot_be_overridden(self):
        with self.assertRaises(TypeError):
            ModelRequestPrepared('r', 'q', 1, (), event_type='wrong')
        with self.assertRaises(TypeError):
            ToolFeedbackPrepared('r', 2, fingerprint_tool_message('c', ''), schema_version=2)

    def test_events_roundtrip_through_shared_writer_without_content(self):
        content = 'PRIVATE-SYNTHETIC-CONTENT\n测试'
        fingerprint = fingerprint_tool_message('c', content)
        events = (
            ModelRequestPrepared('r', 'q1', 1, ()),
            ToolFeedbackPrepared('r', 2, fingerprint),
            ModelRequestPrepared('r', 'q2', 2, (RequestToolMessage(3, fingerprint),)),
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'model.jsonl'
            with JsonlAuditWriter(path, serializer=serialize_model_audit_event) as writer:
                for event in events:
                    writer.write(event)
                text = path.read_text()
                rows = [json.loads(line) for line in text.splitlines()]
            self.assertEqual(len(rows), 3)
            self.assertEqual(rows[0]['tool_messages'], [])
            self.assertEqual(rows[1]['fingerprint'], rows[2]['tool_messages'][0]['fingerprint'])
            self.assertEqual(rows[2]['tool_messages'][0]['message_index'], 3)
            self.assertNotIn('PRIVATE-SYNTHETIC-CONTENT', text)

    def test_unsupported_event_poisoning_uses_shared_writer(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'model.jsonl'
            with JsonlAuditWriter(path, serializer=serialize_model_audit_event) as writer:
                with self.assertRaises(AuditWriteError):
                    writer.write({'event_type': 'unsupported'})
                with self.assertRaises(AuditWriteError):
                    writer.ensure_available()
                self.assertEqual(path.read_bytes(), b'')
