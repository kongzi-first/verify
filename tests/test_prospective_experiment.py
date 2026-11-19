"""Offline contract checks. No sender, model, SSH or device is used."""
from collections import Counter
from pathlib import Path
import sys
import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/'local-knowledge'))
pytest.importorskip('harness_learning_v1', reason='Requires the external kt2 Harness checkout')
from harness_learning_v1.artifacts import read_checked, write_once, reference, digest
from harness_learning_v1.tests.predeployment_fixtures import binding_for
from harness_learning_v1.verification import verify_current_binding
from verify.experiments.protocol import SETTINGS, SCHEMA, post_windows, defer_feedback, finish_pending
from verify.experiments.measurement import score_window
from verify.experiments.report import compare, episode


def test_consecutive_windows_and_half_open_boundary():
    windows = post_windows([6, 8], 10)
    assert [(w['name'], w['start'], w['end']) for w in windows] == [
        ('W2', 10, 12), ('W3', 12, 14), ('W4', 14, 16)]
    row = {'at': 12., 'key': ('packet',)}
    sent = received = Counter({row['key']: 1})
    truth = {(row['key'], 12000000)}
    first = score_window([row], sent, received, truth, set(), 10, 12)
    second = score_window([row], sent, received, truth, set(), 12, 14)
    assert first['attack']['samples'] == 0 and first['leakage_rate'] is None
    assert second['attack']['samples'] == 1 and second['leakage_rate'] == 1


def test_w1_prediction_is_compared_to_future_actual_and_missing_is_not_zero():
    prediction = {'leakage_rate': .02, 'false_positive_rate': 0.}
    actual = {'leakage_rate': .08, 'false_positive_rate': .01,
              'leakage_bounds': [.08, .08], 'false_positive_bounds': [.01, .01]}
    result = compare(prediction, actual, True)
    assert result['leakage_error_pp'] == pytest.approx(6)
    assert result['false_positive_error_pp'] == 1
    assert compare(prediction, actual, False)['leakage_error_pp'] is None


def test_repeated_packet_identity_keeps_uncertainty_instead_of_inventing_delivery():
    row = {'at': 11., 'key': ('repeat',)}
    result = score_window([row], Counter({row['key']: 2}), Counter({row['key']: 1}),
                          {(row['key'], 11000000)}, set(), 10, 12)
    assert result['leakage_bounds'] == [0, 1]
    assert result['leakage_rate'] is None


def test_deterministic_prediction_exists_before_dispatch_and_counts_earlier_preparation(tmp_path):
    binding = binding_for(tmp_path/'upstream', 'udp')
    old_review = read_checked(binding['review_ref'])
    context = read_checked(old_review['context_ref'])
    protocol = write_once(tmp_path/'protocol.json', {'verification_experiment': SETTINGS})
    context_ref = write_once(tmp_path/'context.json', {**context, 'protocol_ref': protocol})
    review_ref = write_once(tmp_path/'upstream/experiment-review.json', {**old_review, 'context_ref': context_ref})
    binding = {**binding, 'review_ref': review_ref, 'business_context_ref': context_ref}
    end = time.perf_counter()
    write_once(tmp_path/'observation-timing.json', {'review_ref': review_ref, 'ack_checkpoint_ms': 25.,
        'observation_ms': 100., 'started_monotonic': end-.2, 'finished_monotonic': end-.1})
    with patch('harness_learning_v1.native_adapters.controller', side_effect=AssertionError('No native dispatch')):
        source = verify_current_binding(binding, tmp_path/'verification')
    report = read_checked(source)
    assert report['verification']['passed']
    assert report['verification']['effect']['status'] == 'skipped'
    assert report['prediction']['leakage_rate'] == 0
    assert report['prediction']['false_positive_rate'] == 0
    assert report['prediction']['predeployment_diagnostic']
    timing = read_checked(reference(tmp_path/'verification/verification-timing.json'))
    assert timing['verification_total_ms'] == pytest.approx(timing['verification_local_wall_ms']+25)
    assert timing['preparation_ms'] >= 25
    assert timing['observation_to_verdict_ms'] >= timing['verification_local_wall_ms']


def feedback_fixture(root):
    folder = root/'lease'; folder.mkdir()
    inputs = write_once(root/'inputs.json', {'window': {'time_range_Client_unix': [6, 8]}})
    report = write_once(root/'verification.json', {'input_ref': inputs, 'plan_sha256': 'a'*64})
    receipt = write_once(root/'receipt.json', {'received_at_unix': 10})
    write_once(folder/'state.json', {'verification_ref': report, 'first_receipt_ref': receipt})
    wire = write_once(root/'wire.json', {'current_window_Client_unix': [10, 12]})
    campaign = SimpleNamespace(protocol={'verification_experiment': SETTINGS},
        row={'clock_samples': [{'offset_lower': 0., 'offset_upper': 0.}]})
    ctx = SimpleNamespace(facts={'current': {'lease': {'handle': {'folder': str(folder)}}}})
    result = {'review_ref': wire, 'needs_revision': True, 'failure_locus': 'state_effect',
              'cumulative_business_feedback': None}
    return campaign, ctx, result


def test_only_attack_revision_is_deferred_and_prediction_windows_do_not_slide(tmp_path):
    campaign, ctx, result = feedback_fixture(tmp_path)
    first = defer_feedback(campaign, result, ctx)
    assert first['post_windows_pending'] and not first['needs_revision']
    assert first['original_needs_revision']
    business = defer_feedback(campaign, {**result, 'failure_locus': 'business_cost'}, ctx)
    assert business['needs_revision']
    later = write_once(tmp_path/'later-wire.json', {'current_window_Client_unix': [16, 18]})
    last = defer_feedback(campaign, {**result, 'review_ref': later}, ctx)
    assert last['needs_revision'] and not last['post_windows_pending']
    assert last['prospective_episode_ref'] == first['prospective_episode_ref']


def test_normal_finish_waits_for_fixed_windows_but_emergency_and_source_end_do_not(tmp_path):
    campaign, ctx, result = feedback_fixture(tmp_path)
    campaign.source_finished = lambda: False
    handle = ctx.facts['current']['lease']['handle']
    with patch('verify.experiments.protocol.time.time', return_value=12):
        assert finish_pending(campaign, handle, ctx)['status'] == 'waiting'
        ctx.facts['current']['feedback'] = {'failure_locus': 'business_cost'}
        assert finish_pending(campaign, handle, ctx) is None
        ctx.facts['current']['feedback'] = {}
        campaign.source_finished = lambda: True
        assert finish_pending(campaign, handle, ctx) is None
    campaign.source_finished = lambda: False
    with patch('verify.experiments.protocol.time.time', return_value=18):
        assert finish_pending(campaign, handle, ctx)['status'] == 'waiting'
        path = Path(handle['folder'])/'state.json'
        state = read_checked(reference(path))
        latest = write_once(tmp_path/'later-runtime.json', {'received_at_unix': 18})
        # Mutable worker state mirrors the native owner's atomic state publication.
        import json
        path.write_text(json.dumps({**state, 'latest_receipt_ref': latest}))
        assert finish_pending(campaign, handle, ctx) is None


def test_early_close_does_not_count_later_windows_as_the_same_policy(tmp_path):
    folder = tmp_path/'lease'; folder.mkdir()
    plan = {'configuration': 'P'}
    binding = write_once(tmp_path/'binding.json', {'native_plan': plan})
    write_once(folder/'request.json', {'binding_ref': binding})
    inputs = write_once(tmp_path/'input.json', {'window': {'time_range_Client_unix': [6, 8]}})
    prediction = {'leakage_rate': 0., 'false_positive_rate': 0.}
    path = tmp_path/'verification.json'
    source = write_once(path, {'input_ref': inputs, 'plan_sha256': digest(plan),
        'verification': {'passed': True}, 'prediction': prediction})
    write_once(tmp_path/'verification-timing.json', {'verification_ref': source})
    receipt = write_once(tmp_path/'receipt.json', {'received_at_unix': 10})
    latest = write_once(tmp_path/'latest.json', {'received_at_unix': 12.5})
    state = {'verification_ref': source, 'first_receipt_ref': receipt,
             'latest_receipt_ref': latest, 'closing_started_at_unix': 13}
    rows = [{'at': t, 'key': (str(t),)} for t in [9., 10.5, 11.5, 12.5, 13.5, 14.5, 15.5, 17.]]
    attack = {(r['key'], round(r['at']*1e6)) for r in rows if r['at'] % 2 < 1}
    business = {(r['key'], round(r['at']*1e6)) for r in rows}-attack
    sent = Counter(r['key'] for r in rows)
    wire = {'trial': {'clock_samples': [{'offset_lower': 0., 'offset_upper': 0.}]},
        'source': rows, 'sent': sent, 'received': sent, 'attack': attack, 'business': business, 'kernel_drops': 0}
    result = episode(path, wire, (folder, state))
    assert len(result['post_windows']) == 3
    assert result['post_windows'][0]['status'] == 'complete'
    assert result['post_windows'][1]['status'] == 'incomplete'
    assert result['post_windows'][1]['leakage_error_pp'] is None


def test_report_pairs_one_frozen_prediction_with_three_future_outcomes_without_reverification(tmp_path):
    import csv
    from verify.experiments.report import analyze
    root = tmp_path/'experiment'; root.mkdir()
    case = root/'udp_known'; case.mkdir()
    protocol = write_once(case/'protocol.json', {'verification_experiment': SETTINGS})
    write_once(root/'experiment.json', {'schema': SCHEMA, 'verification_experiment': SETTINGS})
    write_once(root/'prepared.json', {'cases': [{'scenario': 'udp_known', 'prepared': True, 'protocol_ref': protocol}]})
    folder = case/'defended/native_leases'/'a'; folder.mkdir(parents=True)
    plan = {'configuration': 'P'}
    binding = write_once(folder/'binding.json', {'native_plan': plan})
    write_once(folder/'request.json', {'binding_ref': binding})
    inputs = write_once(folder/'inputs.json', {'window': {'time_range_Client_unix': [6, 8]}})
    prediction = {'leakage_rate': .02, 'false_positive_rate': 0.}
    report = write_once(folder/'verification.json', {'input_ref': inputs, 'plan_sha256': digest(plan),
        'verification': {'passed': True}, 'prediction': prediction})
    write_once(folder/'verification-timing.json', {'verification_ref': report, 'observation_to_verdict_ms': 200,
        'preparation_ms': 100, 'verification_total_ms': 120})
    receipt = write_once(folder/'receipt.json', {'received_at_unix': 10})
    latest = write_once(folder/'latest.json', {'received_at_unix': 16.5})
    write_once(folder/'state.json', {'verification_ref': report, 'first_receipt_ref': receipt,
                                   'latest_receipt_ref': latest, 'closing_started_at_unix': 17})
    write_once(folder/'dispatch-intent.json', {'started_at_unix': 9.5})
    source = [{'at': t, 'key': (str(t),)} for t in [9., 10.5, 11.5, 12.5, 13.5, 14.5, 15.5, 17.]]
    attack = {(r['key'], round(r['at']*1e6)) for r in source if r['at'] in (10.5, 12.5, 14.5)}
    business = {(r['key'], round(r['at']*1e6)) for r in source}-attack
    sent = Counter(r['key'] for r in source)
    received = sent.copy(); del received[('12.5',)]
    wire = {'trial': {'clock_samples': [{'offset_lower': 0., 'offset_upper': 0.}], 'cleanup_errors': [],
                     'configuration_before_sha256': 'clean', 'configuration_after_sha256': 'clean'},
            'source': source, 'sent': sent, 'received': received, 'attack': attack, 'business': business,
            'kernel_drops': 0}
    def load(kind, directory, arm='defended'):
        return {**wire, 'received': sent if arm == 'control' else received}
    write_once(case/'defended/result.json', wire['trial'])
    with patch('verify.experiments.report.load_wire', side_effect=load), \
         patch('harness_learning_v1.verification.verifier_api', side_effect=AssertionError('Do not rewrite W1 prediction')):
        summary = read_checked(analyze(root))
    e = summary['scenarios'][0]['episodes'][0]
    assert e['prediction'] == prediction
    assert [w['actual']['leakage_rate'] for w in e['post_windows']] == [1., 0., 1.]
    assert [w['leakage_error_pp'] for w in e['post_windows']] == pytest.approx([98., -2., 98.])
    assert e['timing']['native_apply_ms'] == 500
    with (root/'analysis/summary.csv').open() as stream:
        rows = list(csv.DictReader(stream))
    assert [r['window'] for r in rows] == ['W2', 'W3', 'W4']


def test_old_experiment_cannot_start_a_sender(tmp_path):
    from verify.experiments.run import run
    write_once(tmp_path/'experiment.json', {'schema': 'old-experiment'})
    with patch('verify.experiments.run.subprocess.Popen') as launch:
        with pytest.raises(ValueError, match='freshly prepared'):
            run(tmp_path)
    launch.assert_not_called()


def test_all_source_freezes_are_checked_before_any_live_dispatch(tmp_path):
    from verify.experiments.run import run, CASES
    write_once(tmp_path/'experiment.json', {'schema': SCHEMA, 'verification_experiment': SETTINGS})
    frozen = write_once(tmp_path/'freeze.json', {'verification_experiment': SETTINGS})
    manifest = write_once(tmp_path/'source-manifest.json', {'explicit_fixture': True})
    payload = write_once(tmp_path/'payload.json', {})
    cases = []
    for name, module in CASES.items():
        schema = 'harness-'+module.removesuffix('_trial').upper()+'-campaign-protocol-1'
        protocol = write_once(tmp_path/(name+'.json'), {'schema': schema, 'verification_experiment': SETTINGS,
            'freeze_before_draw_ref': frozen, 'source_manifest_ref': manifest,
            'private_profile_ref': payload, 'workflow_ref': payload})
        cases.append({'scenario': name, 'prepared': True, 'protocol_ref': protocol})
    write_once(tmp_path/'prepared.json', {'cases': cases})
    with patch('harness_learning_v1.source_freeze.verify_freeze',
               side_effect=[None, None, None, ValueError('stale source freeze')]) as checked, \
         patch('verify.experiments.run.subprocess.Popen') as launch:
        with pytest.raises(ValueError, match='stale source freeze'):
            run(tmp_path)
    assert checked.call_count == 4
    launch.assert_not_called()


def test_source_snapshot_preserves_frozen_model_when_workspace_changes(tmp_path):
    from verify.experiments import snapshot
    workspace = tmp_path/'workspace'
    source = workspace/'local-knowledge/harness_learning_v1/model.py'
    source.parent.mkdir(parents=True)
    source.write_text('VALUE = "frozen"\n')
    original = reference(source)
    archive = tmp_path/'archived-model.py';archive.write_bytes(source.read_bytes())
    manifest = write_once(tmp_path/'manifest.json', {'files': [
        {'original_ref': original, 'snapshot_ref': reference(archive)}]})
    source.write_text('VALUE = "concurrent change"\n')
    with patch.object(snapshot, 'WORKSPACE', workspace):
        result = snapshot.build(manifest['path'], tmp_path/'execution-source')
        assert (result/'harness_learning_v1/model.py').read_bytes() == archive.read_bytes()
        assert 'concurrent change' in source.read_text()
        assert snapshot.build(manifest['path'], result) == result


def test_fixed_window_measurement_does_not_require_legacy_first5010_qualification(tmp_path):
    from verify.experiments.measurement import load_wire
    profile = write_once(tmp_path/'profile.json', {})
    write_once(tmp_path/'protocol.json', {'private_profile_ref': profile})
    folder = tmp_path/'defended'
    write_once(folder/'result.json', {'status': 'ready_for_independent_audit', 'error': None,
        'cleanup_errors': [], 'configuration_before_sha256': 'same', 'configuration_after_sha256': 'same'})
    write_once(tmp_path/'audit-failure.json', {'error': 'Insufficient real packets after current action'})
    row = {'at': 10., 'key': ('actual packet',)}
    with patch('harness_learning_v1.udp_audit.wire', return_value={'capture_stats': {'source': {'kernel_drops': 0}}}), \
         patch('verify.experiments.measurement.read_capture', return_value=[row]), \
         patch('verify.experiments.measurement.private_truth', return_value=({(row['key'], 10000000)}, set())):
        result = load_wire('udp_known', tmp_path)
    assert result['kernel_drops'] == 0
    assert result['audit']['legacy_qualification_granted'] is False
    assert not (folder/'independent-audit.json').exists()


def test_ack_refresh_after_expired_apply_does_not_refresh_initial_binding():
    from verify.experiments.ack_recheck import unrefreshed_binding_paths
    workflow = {'nodes': [
        {'id': 'propose', 'tool': 'agent.propose', 'next': [{'to': 'bind'}]},
        {'id': 'bind', 'tool': 'packet.bind', 'next': [{'to': 'apply'}]},
        {'id': 'apply', 'tool': 'native.apply', 'next': [{'to': 'refresh'}]},
        {'id': 'refresh', 'tool': 'wire.refresh', 'next': [{'to': 'bind'}]},
    ]}
    assert unrefreshed_binding_paths(workflow) == [['propose', 'bind']]
    workflow['nodes'][0]['next'] = [{'to': 'refresh'}]
    assert not unrefreshed_binding_paths(workflow)


def test_ack_refresh_contract_checks_indirect_binding_and_each_proposal_branch():
    from verify.experiments.ack_recheck import unrefreshed_binding_paths
    workflow = {'nodes': [
        {'id': 'first', 'tool': 'agent.propose', 'next': [{'to': 'refresh'}]},
        {'id': 'refresh', 'tool': 'wire.refresh', 'next': [{'to': 'other'}]},
        {'id': 'other', 'tool': 'agent.propose', 'next': [{'to': 'gate'}]},
        {'id': 'gate', 'tool': 'wire.wait', 'next': [{'to': 'bind'}]},
        {'id': 'bind', 'tool': 'packet.bind', 'next': [{'to': '$done'}]},
    ]}
    assert unrefreshed_binding_paths(workflow) == [['other', 'gate', 'bind']]


def test_report_keeps_upstream_ack_failure_separate_from_zero_prediction(tmp_path):
    from verify.experiments.report import analyze
    case = tmp_path/'ack';case.mkdir()
    protocol = write_once(case/'protocol.json', {'verification_experiment': SETTINGS})
    write_once(tmp_path/'experiment.json', {'schema': SCHEMA, 'verification_experiment': SETTINGS})
    write_once(tmp_path/'prepared.json', {'cases': [{'scenario': 'ack', 'prepared': True, 'protocol_ref': protocol}]})
    write_once(case/'defended/result.json', {'status': 'failed_with_evidence_preserved',
        'error': 'Business failed after original owner readiness error', 'cleanup_errors': [],
        'configuration_before_sha256': 'clean', 'configuration_after_sha256': 'clean'})
    write_once(case/'defended/native_leases/a/state.json', {'phase': 'terminal'})
    with patch('verify.experiments.report.load_wire', side_effect=AssertionError('No post-activation windows exist')):
        result = read_checked(analyze(tmp_path))['scenarios'][0]
    assert result['status'] == 'predeployment_not_reached'
    assert result['episodes'] == []
    assert result['cleanup_verified']
    assert result['original_owner_state_refs']
