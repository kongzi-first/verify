"""Fresh ACK experiment with the existing policy-refresh contracts required.

The failed original remains primary failure evidence. This is a declared workflow
repair experiment, not a replacement of its outcome or a relaxation of freshness.
No Harness implementation, expiry, verifier or packet rules are changed.
"""
from pathlib import Path
import time


def unrefreshed_binding_paths(candidate):
    """Find policy-to-binding paths that reach bind before the existing refresh."""
    nodes = {node['id']: node for node in candidate['nodes']}
    violations = []
    for identity, node in nodes.items():
        if node['tool'] != 'agent.propose':
            continue
        pending = [(edge['to'], [identity]) for edge in node['next']]
        seen = set()
        while pending:
            target, path = pending.pop()
            if target in seen or target not in nodes:
                continue
            seen.add(target)
            current = nodes[target]
            if current['tool'] in ('wire.refresh', 'agent.propose'):
                continue
            if current['tool'] == 'packet.bind':
                violations.append(path+[target])
                continue
            pending.extend((edge['to'], path+[target]) for edge in current['next'])
    return violations


def run(output, previous_case, regression_log):
    from harness_learning_v1 import ack_trial
    from harness_learning_v1.ack_checks import CHECKS, validate_candidate
    from harness_learning_v1.artifacts import read_checked, reference, write_once, utc
    from .protocol import SETTINGS

    output, previous_case = Path(output).resolve(), Path(previous_case).resolve()
    previous_ref = reference(previous_case/'defended/result.json')
    previous = read_checked(previous_ref)
    if previous.get('cleanup_errors') or previous['configuration_before_sha256'] != previous['configuration_after_sha256']:
        raise ValueError('The failed original must be fully restored before any fresh preparation')
    output.mkdir(parents=True, exist_ok=False)
    additional = ('observation_expired_after_policy', 'refreshed_policy_inapplicable')
    checks = (*CHECKS, *additional)
    declaration = write_once(output/'recheck-declaration.json', {
        'at_utc': utc(), 'previous_failed_result_ref': previous_ref,
        'previous_case': str(previous_case), 'scope': 'One fresh workflow-repair ACK pair; retain the original failure',
        'additional_pre_draw_contract_checks': list(additional),
        'pre_dispatch_policy_refresh_path_required': True,
        'preparation_edit_limit': 8,
        'preparation_edit_limit_reason': 'Rerouting three policy branches and removing their three orphan nodes needs six atomic edits; online budgets are unchanged',
        'unchanged_online_Harness_and_verifier': True, 'observation_expiry_seconds': 30,
        'existing_tool': 'wire.refresh: read a fresh current window and rebind the unchanged model policy',
        'no_private_future_truth_in_preparation': True,
        'verification_experiment': SETTINGS, 'driver_ref': reference(__file__)})

    def stricter(candidate, registry):
        result = validate_candidate(candidate, registry, selected_cases=checks)
        for case in result.get('cases', []):
            if case['case'] in additional and not case['passes']:
                case['public_fixture_fact'] = (
                    'A successful agent.propose does not refresh its old packet observation. '
                    'Before binding its policy, use the existing wire.refresh tool with '
                    'current.observation.review_ref and current.proposal.playbook_ref. '
                    'It reads a new current window without another model request. '
                    'If source_finished, finish the original owner. If policy_rebound=true, '
                    'bind current.proposal.method_id with current.observation.review_ref; '
                    'do not bind results.sample.review_ref or the old results.revise policy. '
                    'If policy_rebound=false, request a new policy from the refreshed review. '
                    'Preserve failed-response, exact-memory and all existing cleanup branches. '
                    'Do not route this recoverable case to unresolved or finish_observer.')
        paths = unrefreshed_binding_paths(candidate)
        result.setdefault('cases', []).append({
            'case': 'pre_dispatch_policy_refresh', 'passes': not paths,
            'unmet_obligations': ['policy_bound_before_fresh_window: '+' -> '.join(path) for path in paths],
            'public_fixture_fact': (
                'The original real ACK worker closes its observer on a late observation expiry. '
                'Recovery-only refresh after native.apply is too late. EVERY accepted agent.propose '
                'path must call wire.refresh BEFORE packet.bind and native.apply. Retarget successful '
                'revise/revise_after_failed_apply/revise_after_refresh edges to the refresh node. '
                'After policy_rebound=true bind current.proposal.method_id with '
                'current.observation.review_ref, never an old results.sample or results.revise ref. '
                'On policy_rebound=false propose a new policy from the fresh current review, then '
                'refresh again before binding it. Preserve retries, abstention and owned cleanup. '
                'Respect the atomic four-edit budget by fixing ONE incoming branch per transaction: '
                '(1) retarget revise from bind_revised to refresh_observation AND remove the now '
                'unreachable bind_revised node in that SAME transaction; '
                '(2) retarget revise_after_failed_apply from bind_alternative to refresh_observation '
                'while bind_alternative is still reachable from revise_after_refresh; '
                '(3) retarget revise_after_refresh to refresh_observation AND remove the now '
                'unreachable bind_alternative and apply_alternative nodes in that SAME transaction. '
                'Keep bind_refreshed, whose arguments already use fresh current refs. '
                'Do not retarget all three policy branches in one transaction and leave orphan nodes. '
                'Structurally valid intermediate graphs may still fail these cases; they become the '
                'next edit base so the next transaction can fix another branch.')})
        result['all_passed'] = result['all_passed'] and not paths
        return result

    original_validator = ack_trial.validate_candidate
    original_client = ack_trial.DeepSeekClient

    class PreparationClient(original_client):
        def propose_patch(self, task, *args, **kwargs):
            task['maximum_edit_operations_per_proposal'] = 8
            task['requirements'] = [rule.replace('limited to4 edits', 'limited to8 edits')
                                    for rule in task['requirements']]
            task['requirements'].append(
                'For this pre-draw workflow repair, up to8 edits are permitted atomically. '
                'The existing refresh_observation and bind_refreshed nodes are already valid. '
                'Retarget the successful branches of revise, revise_after_failed_apply and '
                'revise_after_refresh to refresh_observation. In the SAME patch remove the '
                'now unreachable bind_revised, bind_alternative and apply_alternative nodes. '
                'This is six edits total. Keep bind_refreshed using current.proposal.method_id '
                'and current.observation.review_ref. No expiry, source, device, verification '
                'threshold or runtime budget may change.')
            return super().propose_patch(task, *args, **kwargs)

    ack_trial.validate_candidate = stricter
    ack_trial.DeepSeekClient = PreparationClient
    try:
        protocol = ack_trial.prepare(output/'ack', regression_log, previous_case/'protocol.json',
                                     background_business=True, verification_experiment=SETTINGS)
    finally:
        ack_trial.validate_candidate = original_validator
        ack_trial.DeepSeekClient = original_client
    # All extra cases must pass before private draw (enforced inside prepare),
    # and the accepted original model patch history remains authenticated.
    write_once(output/'prepared.json', {'declaration_ref': declaration, 'protocol_ref': protocol})
    started = time.time()
    code = ack_trial.run_pair(protocol['path'])
    return write_once(output/'run-result.json', {'exit_code': code, 'elapsed_seconds': time.time()-started,
                                               'protocol_ref': protocol, 'declaration_ref': declaration})
