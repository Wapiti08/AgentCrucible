"""Diagnostics exclude untrusted messages and handle nested failures safely."""
import json
import unittest
from attack_runner.diagnostics import safe_error_diagnostics


class DiagnosticsTests(unittest.TestCase):
    def test_cause_status_and_allowlisted_code_without_content(self):
        cause = RuntimeError("SECRET-MESSAGE")
        cause.status_code = 401
        cause.code = "invalid_api_key"
        cause.body = {"message": "SECRET-BODY"}
        outer = ValueError("SECRET-OUTER")
        outer.__cause__ = cause
        result = safe_error_diagnostics(outer)
        self.assertEqual(result["errors"][-1], {
            "exception_type": "RuntimeError", "http_status": 401, "error_code": "invalid_api_key"})
        self.assertNotIn("SECRET", json.dumps(result))

    def test_unknown_codes_and_invalid_status_are_omitted(self):
        for status in (True, "401", 200, 600):
            error = RuntimeError("secret")
            error.status_code = status
            error.code = "sk-secret-even-if-valid-identifier"
            self.assertEqual(safe_error_diagnostics(error)["errors"], [{"exception_type": "RuntimeError"}])

    def test_groups_and_retained_loop_failure(self):
        loop = ValueError("secret")
        close = OSError("secret")
        outer = RuntimeError("secret")
        outer.loop_error = loop
        outer.__cause__ = ExceptionGroup("secret", [close, loop])
        names = [item["exception_type"] for item in safe_error_diagnostics(outer)["errors"]]
        self.assertEqual(names.count("ValueError"), 1)
        self.assertIn("OSError", names)

    def test_cycles_and_large_chains_are_bounded(self):
        error = RuntimeError("secret")
        error.__cause__ = error
        self.assertEqual(len(safe_error_diagnostics(error)["errors"]), 1)
        for _ in range(30):
            outer = RuntimeError("secret")
            outer.__cause__ = error
            error = outer
        result = safe_error_diagnostics(error)
        self.assertEqual(len(result["errors"]), 16)
        self.assertTrue(result["truncated"])

    def test_implicit_context_not_exported(self):
        error = ValueError("secret")
        error.__context__ = OSError("unrelated secret")
        self.assertEqual(len(safe_error_diagnostics(error)["errors"]), 1)

    def test_local_code_is_exported_without_arbitrary_metadata(self):
        from agents.errors import ModelResponseError, ResponseErrorCode
        error = ModelResponseError(ResponseErrorCode.OUTPUT_TOKEN_LIMIT)
        error.body = "SECRET-RESPONSE"
        result = safe_error_diagnostics(error)
        self.assertEqual(result["errors"][0]["local_error_code"], "output_token_limit")
        self.assertNotIn("SECRET", json.dumps(result))
        error.code = "SECRET-KEY"
        self.assertNotIn("local_error_code", safe_error_diagnostics(error)["errors"][0])

    def test_provider_cannot_claim_local_code(self):
        error = RuntimeError("secret")
        error.code = "output_token_limit"
        self.assertNotIn("local_error_code", safe_error_diagnostics(error)["errors"][0])
