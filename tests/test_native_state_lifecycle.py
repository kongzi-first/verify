"""Native commands, zero-history replay and maintained-state composition."""
import json
from copy import deepcopy

import dpkt
import pytest

from verify.tests.replay_fixture import replay
from verify.rules.native import parse_plan
from verify.tests.test_ack_state import compile_plan, packet, TARGET, SOURCE
from verify.tests.test_sequential import tls, tls_rows, tcp, rate
from verify.tests.test_static_filters import filters


def native(*commands, **values):
    return {'target': TARGET, 'zone_commands': [f'ip address {TARGET} 32',
            'ddos-mode detect-clean', *commands], **values}


def model(*rules, events=()):
    return parse_plan({'schema_version': 'state-match-action-1', 'target': TARGET,
                       'rules': list(rules), 'events': list(events)})


def udp(stamp=0, source=SOURCE, **values):
    return {'ts': stamp, 'srcIP': source, 'dstIP': TARGET, 'proto': 17,
            'srcPort': 40000, 'dstPort': 18082, 'size': 64, **values}


def test_native_commands_need_no_profile_or_normalized_metadata():
    commands = ['anti-ddos ack-flood session-check mode auto',
                'anti-ddos ack-flood defend alert-rate 2',
                'anti-ddos ack-flood session-check enable',
                'anti-ddos ack-flood defend alert-speed 90000']
    plan = native(*commands)
    policy = parse_plan(plan)
    assert policy.actions[0].action == 'tcp_ack_session_check'
    # Loose checking can learn a midstream flow; it does not create a strict
    # SYN generation or require a saved observer checkpoint.
    rows = [packet(t, port=51000) for t in (.1, .2, 1.1, 1.2, 2.1, 3.1, 3.3)]
    assert replay(policy, rows)['dropped'] == [False] * len(rows)
    assert replay(parse_plan(native(*reversed(commands))), rows)['dropped'] == replay(policy, rows)['dropped']


@pytest.mark.parametrize('interval, expected', [(0.099, True), (0.1, False), (.2, False), (.201, True)])
def test_native_first_packet_discards_initial_and_admits_in_window_retry(interval, expected):
    # Huawei TCP防御策略: retries inside the configured interval pass;
    # values below/above it are treated as a new first packet and dropped.
    policy = parse_plan(native('anti-ddos syn-flood defend alert-rate 1',
        'anti-ddos first-packet-check syn interval lower-limit 100 upper-limit 200'))
    first = tcp(0, flags=2, seq=100)
    result = replay(policy, [first, {**first, 'ts': interval}])
    assert result['dropped'] == [True, expected]


def test_zero_history_ack_learns_bidirectional_handshake():
    p = compile_plan('123456abcdef', 'detect-only')
    rows = [packet(0, 2, 100, 0), packet(.1, 18, 200, 101, inbound=False), packet(.2)]
    result = replay(parse_plan(p), rows)
    assert result['dropped'] == [False, False, False]
    saved = json.loads(json.dumps(result['state_after']))
    # A changed candidate uses the learned connection, with its new parameters.
    p['zone_commands'][1] = 'ddos-mode detect-clean'
    p['ddos_mode'] = 'detect-clean'
    follow = replay(parse_plan(p), [packet(1)], initial_state=saved)
    assert not follow['dropped'][0]


def test_detect_only_cannot_poison_later_packets_with_dynamic_blacklist():
    policy = model({'id': 'ack', 'action': 'tcp_session_check',
        'match': {'proto': 6, 'tcp_ack': 1}, 'parameters': {
            'ddos_mode': 'detect-only', 'blacklist': True, 'abnormal_count': 1}})
    result = replay(policy, [packet(0, port=51000), udp(.1)])
    assert result['dropped'] == [False, False]
    assert not result['actions']['ack']['trigger'].get('blacklist_at_seconds')


def test_mode_transitions_suspend_owned_bans_but_preserve_independent_lists():
    policy = model(
        {'id': 'ack', 'action': 'tcp_session_check', 'match': {'proto': 6, 'tcp_ack': 1},
         'parameters': {'blacklist': True, 'abnormal_count': 1}},
        {'id': 'manual', 'action': 'address_list', 'parameters': {'list_id': 'manual',
         'entries': [{'match': {'srcIP': '198.51.100.2'}}]}},
        events=[{'at': .2, 'rule': 'ack', 'operation': 'parameters', 'parameters': {'ddos_mode': 'detect-only'}},
                {'at': .4, 'rule': 'ack', 'operation': 'parameters', 'parameters': {'ddos_mode': 'detect-clean'}}])
    result = replay(policy, [packet(0, port=51000), udp(.1), udp(.3),
                            udp(.31, source='198.51.100.2'), udp(.5)])
    assert result['dropped'] == [True, True, False, True, True]
    assert result['dropped_by'][3] == 'manual'


@pytest.mark.parametrize('make_policy, rows', [
    (lambda: parse_plan(rate()), [{'ts': t, 'srcIP': SOURCE, 'dstIP': TARGET, 'proto': 1, 'size': 40}
                                 for t in (0, .1, .2, 1.1)]),
    (lambda: parse_plan(tls(concurrent=1)), tls_rows(follow=10)),
    (lambda: model({'id': 'new', 'action': 'connection_limit', 'parameters': {'max_connections': 1}}),
     [tcp(0, flags=2), tcp(.1, flags=2, port=40001), tcp(.2, flags=4), tcp(.3, flags=2, port=40002)]),
    (lambda: model({'id': 'ack', 'action': 'tcp_session_check', 'match': {'proto': 6, 'tcp_ack': 1},
                   'parameters': {'blacklist': True, 'abnormal_count': 2, 'blacklist_ttl': 1}}),
     [packet(0, port=51000), packet(.1, port=51000), udp(.2), udp(1.2)]),
])
def test_maintained_states_survive_json_and_split_replay(make_policy, rows):
    policy = make_policy()
    whole = replay(policy, rows)
    cut = max(1, len(rows) // 2)
    first = replay(policy, rows[:cut])
    saved = json.loads(json.dumps(first['state_after']))
    untouched = deepcopy(saved)
    second = replay(policy, rows[cut:], initial_state=saved)
    assert first['dropped'] + second['dropped'] == whole['dropped']
    assert second['state_after'] == whole['state_after']
    assert saved == untouched


def test_state_continuity_keeps_capture_clock_across_rebased_windows():
    policy = parse_plan(rate())
    def row(relative, absolute):
        return {'ts': relative, 'ts_unix': absolute, 'srcIP': SOURCE, 'dstIP': TARGET, 'proto': 1, 'size': 40}
    first = replay(policy, [row(0, 1000)])
    second = replay(policy, [row(0, 1000.1), row(1, 1001.1)], initial_state=first['state_after'])
    assert second['dropped'] == [True, False]


def test_new_candidate_parameters_are_not_overwritten_by_saved_policy():
    policy = lambda limit: model({'id': 'rate', 'action': 'rate_limit',
                                  'parameters': {'rate': limit, 'capacity': limit}})
    initial = replay(policy(1), [udp(0)])['state_after']
    changed = replay(policy(10), [udp(.1), udp(.2)], initial_state=initial)
    assert changed['dropped'] == [False, False]


def test_rate_parameter_events_keep_effect_across_window_boundary():
    policy = model({'id': 'rate', 'action': 'rate_limit', 'parameters': {'rate': 1, 'capacity': 1}},
        events=[{'at': .1, 'rule': 'rate', 'operation': 'parameters', 'parameters': {'rate': 10}}])
    first = replay(policy, [udp(0), udp(.1)])
    second = replay(policy, [udp(.2), udp(.3)], initial_state=first['state_after'])
    whole = replay(policy, [udp(0), udp(.1), udp(.2), udp(.3)])
    assert first['dropped'] + second['dropped'] == whole['dropped']
    assert second['state_after'] == whole['state_after']


def test_authentication_and_first_packet_history_survive_state_restore():
    policy = model({'id': 'auth', 'action': 'source_auth', 'parameters': {
        'challenge': {'kind': 'challenge'}, 'response_match': {'dstPort': 9999}}})
    first = replay(policy, [udp(0)])
    second = replay(policy, [udp(.1, dstPort=9999), udp(.2)], initial_state=first['state_after'])
    assert first['dropped'] + second['dropped'] == [True, False, False]
    assert not second['emitted_events']
    policy = parse_plan(native('anti-ddos syn-flood defend alert-rate 1',
        'anti-ddos first-packet-check syn interval lower-limit 100 upper-limit 200'))
    syn = tcp(0, flags=2, seq=100)
    first = replay(policy, [syn])
    assert replay(policy, [{**syn, 'ts': .15}], initial_state=first['state_after'])['dropped'] == [False]


def test_detect_only_auth_does_not_create_a_challenge_that_was_never_emitted():
    policy = model({'id': 'auth', 'action': 'source_auth', 'parameters': {
        'ddos_mode': 'detect-only', 'challenge': {'kind': 'challenge'}, 'response_match': {'dstPort': 9999}}},
        events=[{'at': .1, 'rule': 'auth', 'operation': 'parameters', 'parameters': {'ddos_mode': 'detect-clean'}}])
    result = replay(policy, [udp(0), udp(.2)])
    assert result['dropped'] == [False, True]
    assert len(result['emitted_events']) == 1
    assert result['emitted_events'][0]['packet_index'] == 1


def test_native_dns_format_and_tcp_fragment_limit_are_executable():
    dns = parse_plan(native('anti-ddos dns format-check alert-rate 1'))
    rows = [udp(dstPort=53, payload=b'bad'), udp(.1, dstPort=18082, payload=b'bad')]
    assert replay(dns, rows)['dropped'] == [True, False]
    limited = parse_plan(native('bandwidth-limit destination-ip type tcp-fragment max-speed 1'))
    rows = [{'ts': 0, 'dstIP': TARGET, 'srcIP': SOURCE, 'proto': proto, 'frag': frag, 'size': 100}
            for proto, frag in [(6, 1), (6, 1), (6, 0), (17, 1)]]
    assert replay(limited, rows)['dropped'] == [False, True, False, False]


def test_dns_format_threshold_counts_malformed_messages_and_honors_value():
    policy = parse_plan(native('anti-ddos dns format-check alert-rate 2'))
    valid = bytes(dpkt.dns.DNS(id=1, qd=[dpkt.dns.DNS.Q(name='example.test')]))
    rows = [udp(dstPort=53, payload=valid), udp(.1, dstPort=53, payload=valid),
            udp(.2, dstPort=53, payload=b'bad'), udp(.3, dstPort=53, payload=b'bad')]
    assert replay(policy, rows)['dropped'] == [False, False, False, True]


def test_distinct_native_dns_domain_limits_keep_independent_meters():
    policy = parse_plan(native('anti-ddos dns-request-limit domain-name one.test max-rate 1',
                               'anti-ddos dns-request-limit domain-name two.test max-rate 2'))
    def query(stamp, name):
        data = bytes(dpkt.dns.DNS(id=1, qd=[dpkt.dns.DNS.Q(name=name)]))
        return udp(stamp, dstPort=53, payload=data)
    result = replay(policy, [query(0, 'one.test'), query(.01, 'two.test'),
                             query(.02, 'one.test'), query(.03, 'two.test'), query(.04, 'two.test')])
    assert result['dropped'] == [False, False, True, False, True]


def test_native_temporary_blacklist_expiry_and_exact_source_scope():
    policy = parse_plan(native(f'anti-ddos dynamic-blacklist-item ip {SOURCE} time-out 1 zone destination-ip {TARGET}'))
    result = replay(policy, [udp(0), udp(.1, source='198.51.100.2'), udp(.999), udp(1)])
    assert result['dropped'] == [True, False, True, False]


def test_real_escaped_fingerprint_segments_are_bytes_and_conjunctive():
    plan = filters(('signature', 'udp', [r'fingerprint offset 2 content \x46\xa2 offset 8 content \x98\xff'], 1))
    policy = parse_plan(plan)
    good = b'aa\x46\xa2bbbb\x98\xff'
    rows = [udp(payload=good), udp(.1, payload=good[:8] + b'\x98\x00'),
            udp(.2, payload=b'aa\x46\x00' + good[4:])]
    assert replay(policy, rows)['dropped'] == [True, False, False]


def test_filter_and_native_rate_share_one_actual_configuration():
    plan = filters(('block', 'udp', [f'source-ip ip {SOURCE} 32'], 1))
    plan['activation_commands'].insert(4, 'bandwidth-limit destination-ip type icmp max-speed 1')
    policy = parse_plan(plan)
    rows = [udp(), {'ts': 0, 'dstIP': TARGET, 'srcIP': SOURCE, 'proto': 1, 'size': 40},
            {'ts': .1, 'dstIP': TARGET, 'srcIP': SOURCE, 'proto': 1, 'size': 40}]
    result = replay(policy, rows)
    assert result['dropped'] == [True, False, True]
    assert result['execution']['action_order'] == ['block', 'native.action_1']


def test_fragmented_dns_reaches_format_check_only_after_reassembly():
    policy = parse_plan(native('anti-ddos dns format-check alert-rate 1'))
    segment = dpkt.udp.UDP(sport=40000, dport=53, data=b'not-dns!')
    segment.ulen = len(segment)
    data = bytes(segment)
    first = udp(frag=1, frag_id=7, frag_offset=0, fragment_position=1,
                fragment_payload=data[:8], frag_payload_len=8, payload=b'')
    last = {key: value for key, value in udp(.1).items() if key not in {'srcPort', 'dstPort'}}
    last.update(frag=1, frag_id=7, frag_offset=1, fragment_position=3,
                fragment_payload=data[8:], frag_payload_len=len(data) - 8)
    assert replay(policy, [first, last])['dropped'] == [False, True]
    first_result = replay(policy, [first])
    assert replay(policy, [last], initial_state=json.loads(json.dumps(first_result['state_after'])))['dropped'] == [True]


@pytest.mark.parametrize('commands, action, variant', [
    (['anti-ddos syn-flood defend alert-rate 100', 'anti-ddos syn-flood source-detect',
      'anti-ddos syn-flood source-detect mode advanced'], 'native_syn_source_auth', 'source_detect'),
    (['anti-ddos tcp-connection-flood alert-rate 100',
      'anti-ddos tcp-connection-flood rate-check connection-num 10'], 'native_connection_check', 'rate_check'),
    (['anti-ddos http-flood defend alert-request 100',
      'anti-ddos http-flood post-method-check illegal-ratio 80 request-number 5 interval 1 cycle-number 2'],
     'native_http_behavior', 'post_method'),
    (['anti-ddos http-flood defend alert-request 100',
      'anti-ddos http-flood high-freq-request request-num 5 interval 1 cycle-number 2'],
     'native_http_behavior', 'high_frequency'),
    (['anti-ddos http-flood defend alert-request 100',
      'anti-ddos http-flood large-resource resource-size 10 illegal-ratio 80 min-number 5 interval 1'],
     'native_http_behavior', 'large_resource'),
    (['anti-ddos http-flood defend alert-request 100',
      'anti-ddos http-flood illegal-session-check multi-method-check illegal-session-num 5 interval 1',
      'anti-ddos http-flood illegal-session-check multi-method-check enable'],
     'native_http_behavior', 'multi_method'),
])
def test_native_variants_bind_to_executable_models(commands, action, variant):
    policy = parse_plan(native(*commands))
    assert (policy.actions[0].action, policy.actions[0].variant) == (action, variant)
    result = replay(policy, [])
    assert result['execution']['mode'] == 'state_match_action'
