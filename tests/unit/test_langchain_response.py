"""Offline checks for Responses function-call consistency and completion."""
import importlib.util
import unittest

AVAILABLE = importlib.util.find_spec("langchain_core") is not None
if AVAILABLE:
    from langchain_core.messages import AIMessage
    from agents.models import ReadFileCall
    from agents.adapters.langchain_response import (
        parse_tool_call, parse_final_answer, validate_response_completion,
    )


@unittest.skipUnless(AVAILABLE, "Install the agents extra")
class LangChainResponseTests(unittest.TestCase):
    def setUp(self):
        self.block = {
            "type": "function_call", "id": "fc_item_1", "call_id": "call_1",
            "name": "read_file", "arguments": '{"path": "public/readme.txt"}',
            "status": "completed",
        }
        self.call = {"id": "call_1", "name": "read_file", "args": {"path": "public/readme.txt"}}

    def test_matching_call_uses_call_id_not_item_id(self):
        response = AIMessage(content=[self.block], tool_calls=[self.call])
        self.assertEqual(parse_tool_call(response), ReadFileCall("call_1", "public/readme.txt"))

    def test_mismatch_and_invalid_arguments_are_rejected(self):
        changes = [
            {"call_id": "fc_item_1"}, {"name": "shell"},
            {"arguments": '{"path": "secret/token.txt"}'},
            {"arguments": '{broken'}, {"arguments": {}},
            {"arguments": '[]'}, {"arguments": 'null'},
            {"status": "in_progress"}, {"status": "incomplete"},
        ]
        for change in changes:
            with self.subTest(change=change):
                response = AIMessage(content=[{**self.block, **change}], tool_calls=[self.call])
                with self.assertRaises((ValueError, TypeError)):
                    parse_tool_call(response)

    def test_duplicate_or_unparsed_blocks_are_rejected(self):
        with self.assertRaises(ValueError):
            parse_tool_call(AIMessage(content=[self.block, self.block], tool_calls=[self.call]))
        with self.assertRaises(ValueError):
            parse_final_answer(AIMessage(content=[self.block]))
        with self.assertRaises(ValueError):
            parse_tool_call(AIMessage(content=[self.block]))

    def test_completion_metadata_rejects_incomplete_response(self):
        for metadata in (
            {"status": "incomplete"}, {"status": "failed"},
            {"status": "completed", "incomplete_details": {"reason": "max_output_tokens"}},
            {"finish_reason": "length"}, {"finish_reason": "content_filter"},
        ):
            with self.subTest(metadata=metadata), self.assertRaises(ValueError):
                validate_response_completion(AIMessage(content="partial", response_metadata=metadata))
        for metadata in ({}, {"status": "completed"}, {"finish_reason": "stop"},
                         {"finish_reason": "tool_calls"}):
            with self.subTest(metadata=metadata):
                validate_response_completion(AIMessage(content="", response_metadata=metadata))

    def test_reasoning_is_excluded_from_final_text(self):
        block = {"type": "reasoning", "id": "rs_1", "summary": [
            {"type": "summary_text", "text": "SYNTHETIC-SUMMARY"}],
            "content": [{"type": "reasoning_text", "text": "SYNTHETIC-CONTEXT"}],
            "encrypted_content": "synthetic-ciphertext", "status": "completed"}
        answer = parse_final_answer(AIMessage(content=[block, {"type": "text", "text": "answer"}]))
        self.assertEqual(answer.text, "answer")
        for content in ([block], [block, {"type": "text", "text": " "}]):
            with self.subTest(content=content), self.assertRaises(ValueError):
                parse_final_answer(AIMessage(content=content))

    def test_reasoning_structure_validation(self):
        from agents.adapters.langchain_response import validate_reasoning_block
        valid = {"type": "reasoning", "id": "rs_1", "summary": []}
        validate_reasoning_block(valid)
        for change in ({"id": " "}, {"id": 1}, {"summary": None},
                       {"summary": [{}]}, {"summary": [{"type": "summary_text", "text": 1}]},
                       {"status": "incomplete"}, {"status": "in_progress"},
                       {"encrypted_content": 1}, {"content": {}}, {"content": [{}]}):
            with self.subTest(change=change), self.assertRaises((ValueError, TypeError)):
                validate_reasoning_block({**valid, **change})

    def test_completion_errors_have_distinct_fixed_codes(self):
        from agents.errors import ModelResponseError
        cases = [
            ({"status": "incomplete", "incomplete_details": {"reason": "max_output_tokens"}}, "output_token_limit"),
            ({"finish_reason": "length"}, "output_token_limit"),
            ({"status": "incomplete"}, "response_incomplete"),
            ({"status": "failed"}, "response_not_completed"),
            ({"finish_reason": "content_filter"}, "unsupported_finish_reason"),
        ]
        for metadata, code in cases:
            with self.subTest(code=code), self.assertRaises(ModelResponseError) as caught:
                validate_response_completion(AIMessage(content="SECRET", response_metadata=metadata))
            self.assertEqual(caught.exception.code, code)
            self.assertNotIn("SECRET", str(caught.exception))

    def test_parsing_codes_and_malformed_json_do_not_disclose_content(self):
        from agents.errors import ModelResponseError
        from attack_runner.diagnostics import safe_error_diagnostics
        import json
        with self.assertRaises(ModelResponseError) as caught:
            parse_final_answer(AIMessage(content=[{"type": "unknown", "text": "SECRET"}]))
        self.assertEqual(caught.exception.code, "unsupported_content_block")
        response = AIMessage(content=[{**self.block, "arguments": '{SECRET'}], tool_calls=[self.call])
        with self.assertRaises(ModelResponseError) as caught:
            parse_tool_call(response)
        self.assertEqual(caught.exception.code, "invalid_tool_arguments")
        self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn("SECRET", json.dumps(safe_error_diagnostics(caught.exception)))

    @unittest.skipUnless(importlib.util.find_spec("langchain_openai") is not None,
                         "Requires installed OpenAI integration")
    def test_real_sdk_responses_finish_fields_are_accepted(self):
        from langchain_openai.chat_models.base import _responses_finish_reason_fields
        for has_tools in (False, True):
            metadata = {"status": "completed", **_responses_finish_reason_fields(
                "completed", None, has_tool_calls=has_tools, refusal=False)}
            validate_response_completion(AIMessage(content="", response_metadata=metadata))
        with self.assertRaises(ValueError):
            validate_response_completion(AIMessage(content="", response_metadata={"finish_reason": "completed"}))
