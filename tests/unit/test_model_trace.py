"""Evidence gaps and adapter rejections must survive pair reporting."""
from pathlib import Path
import tempfile
import unittest

from agents.audit import (
    ModelRequestPrepared, ModelResponseReceived, ModelResponseValidated,
    serialize_model_audit_event,
)
from agents.errors import ResponseErrorCode
from attack_runner.evaluation.agent_impact import AgentImpact, ObservationStatus
from attack_runner.execution.agent_pair import AgentExperimentArm, MatchedToolRead
from attack_runner.evidence.model_trace import correlate_model_trace


class ModelTraceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'model.jsonl'
        self.events = [
            ModelRequestPrepared('run', 'req', 1, ()),
            ModelResponseReceived('run', 'req', 1, 1, 0),
            ModelResponseValidated('run', 'req', 1, 'rejected',
                                   reason=ResponseErrorCode.UNSUPPORTED_TOOL),
        ]

    def trace(self, reads=(), *, extra=''):
        self.path.write_text(''.join(map(serialize_model_audit_event, self.events)) + extra)
        arm = AgentExperimentArm(False, True, False, 0,
            AgentImpact(*([ObservationStatus.NOT_EVALUATED] * 3)), self.path, reads)
        return correlate_model_trace(arm, path=self.path, run_id='run', events=self.events)

    def test_rejection_preserves_reason_without_attributing_policy(self):
        result = self.trace()
        self.assertEqual(result['status'], 'incomplete')
        row = result['rounds'][0]
        self.assertEqual(row['adapter'], 'rejected')
        self.assertEqual(row['reason'], 'unsupported_tool')
        self.assertNotIn('policy', row)

    def test_unmatched_tool_cannot_inherit_another_calls_policy(self):
        self.events[-1] = ModelResponseValidated('run', 'req', 1, 'tool_accepted', 'c1')
        read = MatchedToolRead('other', 'file', 'blocked', 'not_started', 'detected', False)
        result = self.trace((read,))
        self.assertEqual(result['status'], 'incomplete')
        self.assertNotIn('policy', result['rounds'][0])

    def test_extra_persisted_record_invalidates_trace(self):
        self.assertEqual(self.trace(extra='{}\n')['rounds'], [])

    def test_response_from_another_request_is_not_attributed(self):
        self.events[1] = ModelResponseReceived('run', 'wrong', 1, 1, 0)
        self.assertNotIn('adapter', self.trace()['rounds'][0])
