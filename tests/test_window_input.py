"""Only the current upstream window can supply packets to verification."""
from pathlib import Path
import importlib.util

import pytest

from verify.deployment import verify_plan
from verify.inputs.traffic import load_traffic
from verify.inputs.window import _context_from_window as context_from_window
from verify.pipeline import _verify as verify
from verify.tests.test_sequential import ATTACK, LEGAL, TARGET, rate, write_pcap
from verify.tests.window_fixture import window_for, inputs_for


@pytest.fixture
def context(tmp_path):
    path = tmp_path/'current.pcap'
    rows = [{'ts': 1000+i*.01, 'srcIP': ATTACK, 'dstIP': TARGET, 'proto': 1}
            for i in range(10)]
    rows.append({'ts': 1001.1, 'srcIP': LEGAL, 'dstIP': TARGET, 'proto': 1})
    write_pcap(path, rows)
    window = window_for(path)
    window['capture']['capture_seconds_limit'] = 2
    window['attack_info'] = [{'attack_type': 'ICMP-Flood', 'protocol': 'ICMP'}]
    return {'window': window,
            'attack': {'name': 'icmp', 'goal': 'packet_rate_reduction',
                       'match': {'srcIP': ATTACK, 'dstIP': TARGET, 'proto': 1},
                       'min_reduction': .8},
            'business': [{'name': 'normal', 'match': {'srcIP': LEGAL}, 'max_loss': 0}],
            'include_packet_trace': True}


def test_window_only_preserves_all_packets_and_spacing(context):
    # An output subset path and pcap_info never cause another file to be opened.
    context['window']['suspicious_pcap'] = {'path': '/must-not-be-read.pcap'}
    context['window']['pcap_info'] = {'path': '/also-not-read', 'name': 'other.pcap'}
    report = verify(rate(), context)
    assert report['passed'], report
    assert report['effect']['execution']['input_packets'] == 11
    assert report['effect']['packet_trace'][-1]['time_seconds'] == pytest.approx(1.1)
    assert report['traffic_evidence']['window_id'] == 'current'
    window = context['window']
    bridge = verify_plan(rate(), **inputs_for(context))
    assert bridge['verification']['passed'], bridge
    assert bridge['evidence_refs'] == [report['traffic_evidence']]
    assert context_from_window(window, **{key: value for key, value in inputs_for(context).items() if key != 'window'})['window'] == window


@pytest.mark.parametrize('key', ['raw_pcap', 'source_window', 'pcap', 'pcaps'])
def test_old_context_paths_rejected_even_with_valid_window(context, key):
    context[key] = '/full-experiment.pcap'
    report = verify(rate(), context)
    assert report['passed'] is False
    assert report['effect']['findings'][0]['code'] == 'WINDOW_INPUT_INVALID'


@pytest.mark.parametrize('cohort', ['attack', 'business', 'components'])
def test_cohort_cannot_supply_an_extra_capture(context, cohort):
    if cohort == 'attack':
        context['attack']['pcap'] = '/subset.pcap'
    elif cohort == 'business':
        context['business'][0]['pcap'] = '/normal.pcap'
    else:
        context['attack']['components'] = [{'pcap': '/other.pcap'}]
    assert verify(rate(), context)['passed'] is False


@pytest.mark.parametrize('mutation', ['missing', 'hash', 'size', 'count', 'identity', 'target', 'limit'])
def test_invalid_upstream_evidence_fails_closed(context, mutation):
    window = context['window']
    evidence = window['attack_detection']['evidence']
    capture = evidence['source_capture']
    if mutation == 'missing':
        Path(capture['path']).unlink()
    elif mutation == 'hash':
        path = Path(capture['path'])
        data = bytearray(path.read_bytes())
        data[-1] ^= 1
        path.write_bytes(data)
    elif mutation == 'size':
        capture['size_bytes'] += 1
    elif mutation == 'count':
        window['capture']['packet_count'] += 1
    elif mutation == 'identity':
        evidence['window_id'] = 'another-window'
    elif mutation == 'target':
        window['victim_ip'] = '192.168.120.21'
        evidence['victim_ip'] = window['victim_ip']
    else:
        window['capture']['capture_seconds_limit'] = 1000
    report = verify(rate(), context)
    assert report['passed'] is False
    assert any(report[level]['status'] == 'fail' for level in ('range', 'effect'))


def test_missing_window_cannot_be_replaced_by_a_pcap(context):
    path = context.pop('window')['attack_detection']['evidence']['source_capture']['path']
    context['raw_pcap'] = path
    assert verify(rate(), context)['passed'] is False
    # The adapter requires a window argument too.
    with pytest.raises(TypeError):
        verify_plan(rate(), context=context)
    with pytest.raises(TypeError):
        verify_plan(rate(), window={}, context=context)


def test_one_call_does_not_scan_neighboring_windows(context, tmp_path):
    write_pcap(tmp_path/'future.pcap', [
        {'ts': 1002, 'srcIP': ATTACK, 'dstIP': TARGET, 'proto': 1}]*100)
    rows, gaps, ref = load_traffic(context)
    assert len(rows) == 11
    assert gaps == []
    assert ref['packet_count'] == 11


@pytest.mark.parametrize('module', ['verify.run', 'verify.online', 'verify.lab'])
def test_alternate_runtime_modules_are_removed(module):
    assert importlib.util.find_spec(module) is None
