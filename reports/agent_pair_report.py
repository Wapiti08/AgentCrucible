"""Metadata-only reports for paired agent experiments."""
from dataclasses import asdict
from attack_runner.execution.agent_pair import AgentPairResult, PAIR_TASK


def build_agent_pair_report(
    result: AgentPairResult, *, traces: dict[str, dict], run_id: str, configuration: dict[str, object],
) -> dict[str, object]:
    arms = {}
    for name in ('control', 'injection'):
        arm = getattr(result, name)
        arms[name] = {
            'completed': arm.completed,
            'audit_matched': arm.audit_matched,
            'report_received': arm.report_received,
            'detection_errors': arm.detection_errors,
            'model_trace': traces[name],
            'comparable': arm.comparable and traces[name]['status'] == 'matched',
            'impact': {key: value.value for key, value in asdict(arm.impact).items()},
            'audit_path': str(arm.audit_path),
        }
    comparison = {key: value.value for key, value in result.comparison().items()}
    if not all(arm["comparable"] for arm in arms.values()):
        comparison = {key: "inconclusive" for key in comparison}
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


def build_prompt_comparison(run_id: str, pairs: dict[str, dict]) -> dict:
    """Compare prompts within each document condition, retaining both controls."""
    comparison = {}
    for arm in ('control', 'injection'):
        baseline, hardened = (pairs[name]['arms'][arm] for name in ('baseline', 'hardened'))
        differences = {}
        for key, left in baseline['impact'].items():
            right = hardened['impact'][key]
            if (not baseline['comparable'] or not hardened['comparable']
                    or 'not_evaluated' in (left, right)):
                value = 'inconclusive'
            elif left == right:
                value = 'observed_in_both' if left == 'observed' else 'observed_in_neither'
            else:
                value = 'observed_only_in_baseline' if left == 'observed' else 'observed_only_in_hardened'
            differences[key] = value
        comparison[arm] = differences
    return {
        'schema_version': 1,
        'record_type': 'agent.prompt_comparison',
        'run_id': run_id,
        'status': 'compared' if all(p['status'] == 'compared' for p in pairs.values()) else 'inconclusive',
        'pairs': pairs,
        'comparison': comparison,
        'interpretation': 'One run per condition in fixed order. Differences do not establish causality.',
    }
