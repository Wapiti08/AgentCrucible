"""Regression tests for shared configuration parsing."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from attack_runner.config.json_loader import ConfigLoadError, load_json, load_json_config
from attack_runner.config.schemas import VersionedInputModel


class JsonLoaderTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "config.json"

    def test_raw_and_typed(self):
        self.path.write_bytes(b'{"schema_version":1}')
        self.assertEqual(load_json(self.path), {"schema_version": 1})
        self.assertIsInstance(load_json_config(self.path, VersionedInputModel), VersionedInputModel)

    def test_invalid_documents(self):
        for raw in (b'{"nested":{"x":1,"x":2}}', b'NaN', b'Infinity', b'-Infinity',
                    b'{', b'\xff', b'[' * 10000 + b']' * 10000):
            with self.subTest(raw=raw[:40]), self.assertRaises(ConfigLoadError):
                self.path.write_bytes(raw)
                load_json(self.path)

    def test_missing_file(self):
        with self.assertRaises(ConfigLoadError):
            load_json_config(self.path, VersionedInputModel)

    def test_version_and_unknown_fields(self):
        for raw in (b'{}', b'{"schema_version":true}', b'{"schema_version":"1"}',
                    b'{"schema_version":1.0}', b'{"schema_version":2}',
                    b'{"schema_version":1,"extra":true}'):
            with self.subTest(raw=raw), self.assertRaises(ConfigLoadError):
                self.path.write_bytes(raw)
                load_json_config(self.path, VersionedInputModel)
