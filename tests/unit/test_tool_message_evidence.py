"""Fingerprint collection and comparison without provider calls."""
import importlib.util
import unittest

from agents.audit import RequestToolMessage, fingerprint_tool_message

AVAILABLE = importlib.util.find_spec('langchain_core') is not None
if AVAILABLE:
    from langchain_core.messages import HumanMessage, SystemMessage, ToolMessage
    from agents.adapters.langchain_messages import (
        collect_tool_message_evidence, compare_tool_message_evidence,
    )


@unittest.skipUnless(AVAILABLE, 'Requires agents extra')
class ToolMessageEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.first = fingerprint_tool_message('c1', 'first')
        self.second = fingerprint_tool_message('c2', 'second')
        self.expected = {'c1': self.first, 'c2': self.second}
        self.actual = (RequestToolMessage(3, self.first), RequestToolMessage(5, self.second))

    def test_collect_uses_full_message_indexes_and_actual_content(self):
        content = '合成内容\nprivate'
        messages = [SystemMessage(content='policy'), HumanMessage(content='task'),
                    ToolMessage(content=content, tool_call_id='c1')]
        result = collect_tool_message_evidence(messages)
        self.assertEqual(result, (RequestToolMessage(2, fingerprint_tool_message('c1', content)),))
        self.assertNotIn('private', repr(result))

    def test_empty_messages_and_initial_request(self):
        self.assertEqual(collect_tool_message_evidence([HumanMessage(content='task')]), ())
        self.assertIsNone(compare_tool_message_evidence((), expected={}))

    def test_non_string_tool_content_rejected(self):
        with self.assertRaises(TypeError):
            collect_tool_message_evidence([
                ToolMessage(content=[{'type': 'text', 'text': 'example'}], tool_call_id='c1')])

    def test_equal_content_and_relative_order_with_shifted_positions(self):
        for actual in (self.actual, (RequestToolMessage(4, self.first), RequestToolMessage(8, self.second))):
            self.assertIsNone(compare_tool_message_evidence(actual, expected=self.expected))

    def test_missing_extra_duplicate_and_reordered_messages(self):
        variants = ((), self.actual[:1], self.actual + (RequestToolMessage(7, fingerprint_tool_message('c3', 'third')),),
                    (self.actual[0], self.actual[0], self.actual[1]), tuple(reversed(self.actual)))
        for actual in variants:
            with self.subTest(actual=actual):
                self.assertEqual(compare_tool_message_evidence(actual, expected=self.expected),
                                 'tool_call_sequence_mismatch')

    def test_changed_content_even_with_equal_byte_length(self):
        for content in ('FIRST', 'longer changed content'):
            actual = (RequestToolMessage(3, fingerprint_tool_message('c1', content)), self.actual[1])
            self.assertEqual(compare_tool_message_evidence(actual, expected=self.expected),
                             'tool_feedback_mismatch')
        self.assertEqual(self.expected['c1'], self.first)
