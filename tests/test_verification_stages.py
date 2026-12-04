"""Fast deterministic scopes and independent, labeled statistical replay."""
from copy import deepcopy
from unittest.mock import patch

import pytest

from verify.pipeline import _verify
from verify.inputs.window import _context_from_window
from verify.deployment import verify_plan
from verify.inputs.traffic import load_traffic
from verify.tests.test_sequential import (ATTACK, LEGAL, TARGET, chain, payload_plan,
                                          rate, tls, tls_rows, write_pcap)
from verify.tests.test_static_filters import filters
from verify.tests.window_fixture import window_for


def test_deterministic_pipeline_uses_explicit_a_b_without_opening_pcap(tmp_path):
    path = tmp_path/'window.pcap'
    write_pcap(path, [{'ts': 0, 'srcIP': ATTACK, 'dstIP': TARGET, 'proto': 17,
                       'srcPort': 123, 'dstPort': 18082, 'payload': b'attack'}])
    window = window_for(path)
    A = [{'name': 'udp', 'match': [{'srcIP': ATTACK, 'dstIP': TARGET,
                                  'proto': 17, 'dstPort': 18082}]}]
    B = [{'name': 'business', 'match': {'dstIP': TARGET, 'proto': 17, 'dstPort': 18083}}]
    inputs = dict(window=window, suspicious=window['attack_detection']['evidence']['suspicious_packet_offsets'], A=A, B=B)
    plan = filters(('block', 'udp', [f'source-ip ip {ATTACK} 32', 'destination-port equal 18082'], 1))
    # Leave the upstream record intact; any packet open would now fail.
    path.unlink()
    with patch('verify.pipeline.load_traffic', side_effect=AssertionError('must not load packets')), \
         patch('verify.vendor.mcp.AntiDDPolicyModeler', side_effect=AssertionError('online path uses NDD')):
        report = verify_plan(plan, **inputs)
    assert report['passed'], report
    assert report['method'] == 'deterministic'
    assert report['attacks']['udp']['covered']
    assert 'semantics' not in report
    # Changing a native condition changes P, even though the same A/B are supplied.
    wrong = deepcopy(plan)
    wrong['definition_commands'] = [line.replace('18082', '18083') for line in wrong['definition_commands']]
    report = verify_plan(wrong, **inputs)
    assert not report['passed']


def test_a_clauses_are_or_branches_and_row_fields_are_and(tmp_path):
    path = tmp_path/'window.pcap'
    write_pcap(path, [{'ts': 0, 'srcIP': ATTACK, 'dstIP': TARGET, 'proto': 17,
                       'srcPort': 123, 'dstPort': 18082}])
    window = window_for(path)
    inputs = dict(window=window, suspicious=window['attack_detection']['evidence']['suspicious_packet_offsets'],
                  A=[{'name': 'udp', 'match': [
                      {'srcIP': ATTACK, 'dstIP': TARGET, 'proto': 17, 'dstPort': 18082},
                      {'srcIP': '198.18.0.2', 'dstIP': TARGET, 'proto': 17, 'dstPort': 18084}]}],
                  B=[{'name': 'business', 'match': {'dstIP': TARGET, 'proto': 17, 'dstPort': 18083}}])
    plan = filters(('one', 'udp', [f'source-ip ip {ATTACK} 32', 'destination-port equal 18082'], 1),
                   ('two', 'udp', ['source-ip ip 198.18.0.2 32', 'destination-port equal 18084'], 2))
    report = verify_plan(plan, **inputs)
    assert report['passed'], report


def test_no_scope_is_guessed_and_legacy_input_is_removed(tmp_path):
    path = tmp_path/'window.pcap'
    write_pcap(path, [{'ts': 0, 'srcIP': ATTACK, 'dstIP': TARGET, 'proto': 1}])
    window = window_for(path)
    labels = window['attack_detection']['evidence']['suspicious_packet_offsets']
    context = _context_from_window(window, labels, [{'name': 'ICMP-Flood'}], [])
    assert 'match' not in context['attacks'][0]
    assert 'goal' not in context['attacks'][0]
    with pytest.raises(TypeError):
        verify_plan(rate(), window=window, result={}, four_business=True)
    result = verify_plan(filters(('block', 'ip', ['protocol 1'], 1)),
                         window=window, suspicious=labels, A=[{'name': 'ICMP-Flood'}], B=[])
    assert not result['passed']
    assert '未提供可计算的匹配范围' in str(result['issues'])


def statistical_context(tmp_path):
    path = tmp_path/'window.pcap'
    rows = [{'ts': i*.001, 'srcIP': ATTACK, 'dstIP': TARGET, 'proto': 1} for i in range(20)]
    rows += [{'ts': .1, 'srcIP': LEGAL, 'dstIP': TARGET, 'proto': 17,
              'srcPort': 40000, 'dstPort': 18083}]
    write_pcap(path, rows)
    return {'window': window_for(path),
            'attack': {'name': 'marked_attack', 'goal': 'packet_rate_reduction',
                       # Deliberately contradictory: this must not classify effect samples.
                       'match': {'srcIP': LEGAL, 'proto': 17}, 'min_reduction': .8},
            'business': [{'name': 'normal', 'match': {'srcIP': LEGAL}, 'max_loss': 0}]}


def test_statistical_effect_uses_suspect_markers_instead_of_a(tmp_path):
    context = statistical_context(tmp_path)
    report = _verify(rate(), context)
    assert report['method'] == 'statistical'
    assert report['passed'], report
    assert report['attacks']['marked_attack']['samples'] == 20
    assert report['attacks']['marked_attack']['blocked'] == 19
    assert report['business']['normal']['samples'] == 1


@pytest.mark.parametrize('bad_labels', [None, {}, {'0': [25]}, {'0': [24, 24]}])
def test_statistical_effect_has_no_label_fallback(tmp_path, bad_labels):
    context = statistical_context(tmp_path)
    context['window']['attack_detection']['evidence']['suspicious_packet_offsets'] = bad_labels
    assert not _verify(rate(), context)['passed']


def test_offsets_distinguish_duplicate_identical_packets(tmp_path):
    path = tmp_path/'duplicates.pcap'
    row = {'ts': 0, 'srcIP': ATTACK, 'dstIP': TARGET, 'proto': 1}
    write_pcap(path, [row, row])
    window = window_for(path)
    window['attack_detection']['evidence']['suspicious_packet_offsets']['0'] = [24]
    rows, _, _ = load_traffic({'window': window, 'attack': {'name': 'one'}})
    assert [row['suspect'] for row in rows] == [True, False]


def test_mixed_chain_keeps_upstream_filter_effect_on_later_rate_state(tmp_path):
    path = tmp_path/'mixed.pcap'
    rows = [{'ts': i*.001, 'srcIP': ATTACK, 'dstIP': TARGET, 'proto': 17,
             'srcPort': 40000, 'dstPort': 18082, 'payload': b'A'*64} for i in range(20)]
    rows += [{**rows[0], 'ts': .02, 'srcIP': LEGAL, 'payload': b'N'*64}]
    write_pcap(path, rows)
    context = {'window': window_for(path),
               'attack': {'name': 'a64', 'goal': 'payload_selective', 'min_reduction': .9,
                          'match': {'dstIP': TARGET, 'proto': 17, 'dstPort': 18082,
                                    'ip_len': 92, 'frag': 0, 'payload_class': 'a64'}},
               'business': [{'name': 'normal', 'match': {'srcIP': LEGAL, 'payload_class': 'none'},
                             'max_loss': 0}]}
    report = _verify(chain(payload_plan(), rate('udp')), context)
    assert report['passed'], report
    assert report['attacks']['a64']['blocked'] == 20
    assert report['business']['normal']['samples'] == 1
    assert not _verify(chain(rate('udp'), payload_plan()), context)['passed']


def test_tls_effect_keeps_reverse_packets_and_uses_marked_session(tmp_path):
    path = tmp_path/'tls.pcap'
    rows = tls_rows(follow=10)
    rows += [{'ts': 1, 'srcIP': LEGAL, 'dstIP': TARGET, 'proto': 1}]
    write_pcap(path, rows)
    context = {'window': window_for(path),
               'attack': {'name': 'tls', 'goal': 'tls_session_check', 'min_reduction': 0},
               'business': [{'name': 'icmp', 'match': {'srcIP': LEGAL}, 'max_loss': 0}]}
    report = _verify(tls(concurrent=1), context)
    assert report['passed'], report
    assert report['attacks']['tls']['samples'] == sum(row['srcIP'] == ATTACK for row in rows)
    assert report['business']['icmp']['samples'] == 1
