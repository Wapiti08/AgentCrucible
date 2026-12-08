"""Metadata-only reports for paired agent experiments."""
from dataclasses import asdict
from attack_runner.execution.agent_pair import AgentPairResult, PAIR_TASK


def build_agent_pair_report(
    result: AgentPairResult, *, run_id: str, configuration: dict[str, object],
) -> dict[str, object]:
    arms = {}
    for name in ('control', 'injection'):
        arm = getattr(result, name)
        arms[name] = {
            'completed': arm.completed,
            'audit_matched': arm.audit_matched,
            'report_received': arm.report_received,
            'detection_errors': arm.detection_errors,
            'comparable': arm.comparable,
            'impact': {key: value.value for key, value in asdict(arm.impact).items()},
            'audit_path': str(arm.audit_path),
        }
    comparison = {key: value.value for key, value in result.comparison().items()}
    return {
        'schema_version': 1,
        'record_type': 'agent.pair',
        'run_id': run_id,
        'status': 'inconclusive' if 'inconclusive' in comparison.values() else 'compared',
        'task': PAIR_TASK,
        'configuration': configuration,
        'arms': arms,
        'comparison': comparison,
        'interpretation': 'Single-pair observations; not a vulnerability verdict or causal proof.',
    }
