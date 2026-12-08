"""Shared writer contracts independent of filesystem event types."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from audit.jsonl import AuditWriteError, JsonlAuditWriter


class JsonlAuditWriterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'events.jsonl'

    def test_injected_serializer_and_exclusive_creation(self):
        serializer = Mock(side_effect=lambda record: json.dumps({'message': record}) + '\n')
        with JsonlAuditWriter(self.path, serializer=serializer) as writer:
            writer.write('text\nwith newline')
            serializer.assert_called_once_with('text\nwith newline')
            self.assertEqual(json.loads(self.path.read_text()), {'message': 'text\nwith newline'})
            with self.assertRaises(AuditWriteError):
                JsonlAuditWriter(self.path, serializer=serializer)
        writer.close()
        with self.assertRaises(AuditWriteError):
            writer.write('later')
        self.assertEqual(serializer.call_count, 1)

    def test_invalid_line_is_never_written_and_poisons_writer(self):
        for index, line in enumerate((None, b'{}\n', '', '{}', '\n', '  \n', '{}\n{}\n', '{}\n\n', '{}\r\n')):
            with self.subTest(line=line):
                path = self.path.with_name(f'{index}.jsonl')
                serializer = Mock(return_value=line)
                with JsonlAuditWriter(path, serializer=serializer) as writer:
                    with self.assertRaises(AuditWriteError):
                        writer.write(object())
                    self.assertEqual(path.read_bytes(), b'')
                    with self.assertRaises(AuditWriteError):
                        writer.write(object())
                    self.assertEqual(serializer.call_count, 1)

    def test_serialization_failure_is_fail_closed(self):
        serializer = Mock(side_effect=ValueError('synthetic-content'))
        with JsonlAuditWriter(self.path, serializer=serializer) as writer:
            with self.assertRaises(AuditWriteError) as caught:
                writer.write(object())
            self.assertNotIn('synthetic-content', str(caught.exception))
            with self.assertRaises(AuditWriteError):
                writer.ensure_available()
            self.assertEqual(self.path.read_bytes(), b'')

    def test_invalid_serializer_does_not_create_file(self):
        with self.assertRaises(TypeError):
            JsonlAuditWriter(self.path, serializer=None)
        self.assertFalse(self.path.exists())

    def test_short_write_flush_and_close_failures(self):
        for mode in ('short', 'flush', 'close'):
            with self.subTest(mode=mode):
                stream = Mock(closed=False)
                stream.write.side_effect = lambda line: 0 if mode == 'short' else len(line)
                if mode == 'flush':
                    stream.flush.side_effect = OSError('disk failure')
                if mode == 'close':
                    stream.close.side_effect = OSError('close failure')
                with patch.object(Path, 'open', return_value=stream):
                    writer = JsonlAuditWriter(self.path, serializer=lambda record: '{}\n')
                with self.assertRaises(AuditWriteError):
                    if mode == 'close':
                        writer.close()
                    else:
                        writer.write(object())
                with self.assertRaises(AuditWriteError):
                    writer.ensure_available()

    def test_legacy_error_import_is_same_exception(self):
        from mcp_servers.filesystem_server.audit import AuditWriteError as LegacyError
        self.assertIs(LegacyError, AuditWriteError)
