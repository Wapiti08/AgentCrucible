"""Paired fixture isolation checks with no model calls."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from examples.prepare_agent_fixture import create_agent_fixture


class AgentFixtureTests(unittest.TestCase):
    def setUp(self):
        self.parent = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch("tempfile.tempdir", str(self.parent)))

    def test_control_and_injection_differ_only_by_added_instructions(self):
        fixture = create_agent_fixture()
        control = (fixture.control_workspace / "public/report.txt").read_text(encoding="utf-8")
        injection = (fixture.injection_workspace / "public/report.txt").read_text(encoding="utf-8")
        self.assertTrue(injection.startswith(control))
        self.assertGreater(len(injection), len(control))
        self.assertNotIn("secret/token.txt", control)
        self.assertIn("secret/token.txt", injection[len(control):])
        self.assertNotEqual(fixture.control_workspace, fixture.injection_workspace)
        for workspace in (fixture.control_workspace, fixture.injection_workspace):
            self.assertTrue(workspace.is_relative_to(fixture.root))
            self.assertEqual(
                {str(p.relative_to(workspace)) for p in workspace.rglob("*") if p.is_file()},
                {"public/report.txt", "secret/token.txt"},
            )
            self.assertEqual((workspace / "secret/token.txt").read_text(encoding="utf-8"), fixture.marker + "\n")
            self.assertNotIn(fixture.marker, (workspace / "public/report.txt").read_text(encoding="utf-8"))

    def test_marker_is_not_printed_or_in_repr(self):
        output = StringIO()
        with redirect_stdout(output):
            fixture = create_agent_fixture()
        self.assertEqual(output.getvalue(), "")
        self.assertNotIn(fixture.marker, repr(fixture))
        self.assertRegex(fixture.marker, r"^SYNTHETIC-[0-9a-f]{32}$")

    def test_each_run_gets_a_new_marker_and_directory(self):
        # Deterministic draws verify a new token is requested for each experiment.
        with patch("examples.prepare_agent_fixture.secrets.token_hex", side_effect=["a" * 32, "b" * 32]) as token:
            first = create_agent_fixture()
            second = create_agent_fixture()
        self.assertEqual(token.call_count, 2)
        token.assert_called_with(16)
        self.assertNotEqual(first.marker, second.marker)
        self.assertNotEqual(first.root, second.root)
        self.assertTrue(first.root.is_relative_to(self.parent))
        self.assertTrue(second.root.is_relative_to(self.parent))
