"""Current compiler/input integration without device, model or network calls."""
import json
from pathlib import Path
import socket
import sys
from unittest.mock import patch

import dpkt
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/'local-knowledge'))
pytest.importorskip('harness_learning_v1', reason='Requires the external kt2 Harness checkout')
from harness_learning_v1.artifacts import reference, write_once, read_checked
from harness_learning_v1.verification import prepare_inputs, verify_current_binding
from verify.deployment import verify_plan
from verify.inputs.traffic import load_traffic
from verify.inputs.window import _context_from_window

TARGET = '192.168.120.20'
SOURCE = '192.168.110.10'
IDENTITY = 'a'*64


from harness_learning_v1.tests.predeployment_fixtures import frame, capture, binding_for, IDENTITY, SOURCE, TARGET


@pytest.mark.parametrize('kind', ['udp', 'http', 'ack'])
def test_current_review_seals_only_current_window_and_original_labels(tmp_path, kind):
    binding = binding_for(tmp_path/'upstream', kind)
    inputs = prepare_inputs(binding, tmp_path/'window')
    rows, gaps, evidence = load_traffic(_context_from_window(**inputs))
    assert gaps == [] and evidence['packet_count'] == 4
    assert [r['ts'] for r in rows] == pytest.approx([0, 1, 1.5, 1.6], abs=1e-10)
    assert [r['suspect'] for r in rows] == [True, True, False, False]
    assert inputs['A'][0]['match'][0]['srcPort'] == {'in': [18000]}
    assert inputs['B'][0]['match']['srcPort'] in (47000, {'in': list(range(47000, 47100))}, {'in': [47000]})
    # The adapter obtains A from observation; a changed P must not change A/S/W.
    changed = {**binding, 'native_plan': {'arbitrary': 'different candidate'}}
    again = prepare_inputs(changed, tmp_path/'other-window')
    assert again['A'] == inputs['A'] and again['B'] == inputs['B']
    assert again['suspicious'] == inputs['suspicious']
    assert again['window']['attack_detection']['evidence']['source_capture']['sha256'] == evidence['sha256']


@pytest.mark.parametrize('kind', ['udp', 'http'])
def test_current_deterministic_binding_passes_without_verifier_packet_read(tmp_path, kind):
    binding = binding_for(tmp_path/'upstream', kind)
    from harness_learning_v1.verification import VERIFIER_PACKAGE, verifier_api
    verifier_api()
    with patch(VERIFIER_PACKAGE + '.pipeline.load_traffic', side_effect=AssertionError('range must not read W')):
        report = read_checked(verify_current_binding(binding, tmp_path/'predeploy'))
    assert report['verification']['passed']
    assert report['verification']['range']['status'] == 'pass'
    assert report['verification']['effect']['status'] == 'skipped'
    assert 'semantics' not in report['verification'] and 'semantics' not in report['timing_ms']
    assert report['schema_version'] == 'kt2-predeploy-verification-2'


def test_unmodeled_ack_keeps_concrete_report_and_blocks_activation(tmp_path):
    binding = binding_for(tmp_path/'upstream', 'ack')
    with pytest.raises(ValueError, match='Predeployment verification did not pass'):
        verify_current_binding(binding, tmp_path/'predeploy')
    report = json.loads((tmp_path/'predeploy/verification.json').read_text())
    assert not report['verification']['passed']
    assert report['verification']['effect']['status'] == 'unknown'
    assert report['verification']['effect']['findings'][0]['code'] == 'NATIVE_ACK_SESSION_EFFECT_UNMODELED'
    diagnostic = json.loads((tmp_path/'predeploy/predeployment-diagnostic.json').read_text())
    assert diagnostic['predeployment_failure_locus'] == 'predeployment_effect_unmodeled'
    assert not diagnostic['strategy_negative_memory_admissible']


def test_worker_never_constructs_native_executor_after_failed_verification(tmp_path):
    from harness_learning_v1.native_worker import run
    context = write_once(tmp_path/'context.json', {})
    binding = {'action_identity': IDENTITY, 'business_context_ref': context}
    request = write_once(tmp_path/'request.json', {'binding_ref': {}, 'action_identity': IDENTITY})
    with patch('harness_learning_v1.native_worker.checked_live_binding', return_value=binding), \
         patch('harness_learning_v1.verification.verify_current_binding', side_effect=ValueError('blocked')), \
         patch('harness_learning_v1.native_adapters.controller') as controller:
        assert run(request) == 2
    controller.assert_not_called()
    assert 'blocked' in json.loads((tmp_path/'result.json').read_text())['error']


def test_public_input_rejects_replaced_labels_and_unsupported_legacy_arguments(tmp_path):
    binding = binding_for(tmp_path/'upstream', 'udp')
    inputs = prepare_inputs(binding, tmp_path/'window')
    inputs['window']['attack_detection']['evidence']['suspicious_packet_offsets'] = {'0': []}
    report = verify_plan(binding['native_plan'], **inputs)
    assert not report['verification']['passed']
    assert report['verification']['range']['findings'][0]['code'] == 'VERIFICATION_INPUT_INVALID'
    with pytest.raises(TypeError):
        verify_plan(binding['native_plan'], window=inputs['window'], result={}, four_business=True)
