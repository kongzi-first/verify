"""Eight action families and interactions through the shared execution core."""
from copy import deepcopy

import dpkt
import pytest

from verify.rules.native import parse_plan
from verify.rules.matching import matches
from verify.rules.symbolic import compare_spaces
from verify.effect.models import bind_actions
from verify.effect.runtime import replay
from verify.effect.states import FragmentState
from verify.pipeline import _verify
from verify.tests.test_sequential import (
    TARGET, ATTACK, LEGAL, tcp, chain, rate, payload_plan, write_pcap)
from verify.tests.window_fixture import window_for


def rule(identity, action, match=None, **parameters):
    return {'id': identity, 'action': action, 'match': match or {}, 'parameters': parameters}


def plan(*rules, **settings):
    return {'schema_version': 'state-match-action-1', 'target': TARGET,
            'rules': list(rules), **settings}


def udp(stamp=0, source=ATTACK, **fields):
    return {'ts': stamp, 'srcIP': source, 'dstIP': TARGET, 'proto': 17, 'srcPort': 40000,
            'dstPort': 18082, 'size': 100, **fields}


def run(config, rows):
    return replay(parse_plan(config), rows)


@pytest.mark.parametrize('source,expected', [
    ('192.0.2.63', False), ('192.0.2.64', True), ('192.0.2.95', True), ('192.0.2.96', False),
    ('198.51.100.7', True), ('198.51.100.8', False)])
@pytest.mark.parametrize('backend', ['ndd', 'mcp'])
def test_address_ranges_sets_exceptions_and_symbolic_agreement(source, expected, backend):
    selector = {'all': [
        {'dstIP': TARGET},
        {'any': [{'srcIP': {'range': ['192.0.2.64', '192.0.2.95']}},
                 {'srcIP': {'in': ['198.51.100.7', '203.0.113.0/24']}}]},
        {'not': {'srcIP': '203.0.113.8'}}]}
    policy = parse_plan(plan(rule('block', 'drop', selector)))
    packet = udp(source=source)
    result = replay(policy, [packet])
    assert result['dropped'] == [expected]
    compared = compare_spaces(policy, {'srcIP': source, 'dstIP': TARGET}, [], backend=backend)
    assert (compared['attack_inside'] is not None) is expected
    assert matches(packet, selector) is expected


def test_whitelist_priority_and_exemption_scope():
    white = rule('white', 'exempt', {'srcIP': LEGAL}, exempt=['filter'])
    white.update(module='lists', priority=20)
    black = rule('black', 'address_list', list_id='manual',
                 entries=[{'match': {'srcIP': LEGAL}, 'decision': 'drop'}])
    black.update(module='lists', priority=10)
    block = rule('filter', 'drop', {'proto': 17})
    # Descending priority lets white exempt only filter; it still sees blacklist.
    config = plan(white, black, block, execution={'priority_direction': 'descending'})
    assert run(config, [udp(source=LEGAL)])['dropped'] == [True]
    white['parameters']['exempt'] = ['*']
    assert run(config, [udp(source=LEGAL)])['dropped'] == [False]
    config['execution']['priority_direction'] = 'ascending'
    assert run(config, [udp(source=LEGAL)])['dropped'] == [True]


def test_list_ttl_updates_and_withdrawal():
    config = plan(rule('list', 'address_list', list_id='temporary'), events=[
        {'at': 0, 'rule': 'list', 'operation': 'add_list', 'match': {'srcIP': ATTACK}, 'ttl': 1},
        {'at': 2, 'rule': 'list', 'operation': 'add_list', 'match': {'srcIP': ATTACK}},
        {'at': 3, 'rule': 'list', 'operation': 'remove_list', 'match': {'srcIP': ATTACK}}])
    assert run(config, [udp(t) for t in (0, .9, 1, 2, 3)])['dropped'] == [True, True, False, True, False]


def test_match_selects_traffic_and_action_updates_list():
    update = rule('learn', 'list_update', {'dstPort': 18082}, list_id='sources',
                  fields=['srcIP'], ttl=1)
    update['module'] = 'filter'
    lookup = rule('block', 'address_list', list_id='sources')
    lookup['module'] = 'rate'
    config = plan(update, lookup)
    rows = [udp(), udp(.1, dstPort=18083), udp(1.1, dstPort=18083)]
    assert run(config, rows)['dropped'] == [True, True, False]


def test_multi_field_payload_filters():
    selector = {'all': [
        {'proto': 17, 'dstPort': {'in': [18082, {'range': [20000, 20100]}]}},
        {'any': [{'payload': {'hex_at': [1, '4142']}}, {'payload': {'contains': 'BAD'}}]}]}
    rows = [udp(payload=b'xAB'), udp(.1, payload=b'xAC'), udp(.2, payload=b'BAD', dstPort=30000)]
    assert run(plan(rule('filter', 'drop', selector)), rows)['dropped'] == [True, False, False]


def test_subnet_rate_and_live_parameter_changes():
    config = plan(rule('limit', 'rate_limit', rate=1, capacity=1, group_by=['srcIP'], prefix=24),
                  events=[{'at': .2, 'rule': 'limit', 'operation': 'parameters',
                           'parameters': {'rate': 10, 'capacity': 2}}])
    rows = [udp(0, '198.18.0.1'), udp(.1, '198.18.0.2'), udp(.2, '198.18.1.1'),
            udp(.3, '198.18.0.3')]
    assert run(config, rows)['dropped'] == [False, True, False, False]


def test_connection_capacity_counts_admitted_flows_and_releases_on_fin():
    config = plan(rule('connections', 'connection_limit', {'dstIP': TARGET, 'proto': 6},
                       max_connections=1, group_by=['dstIP']))
    rows = [tcp(0, flags=2, seq=99, service=80, port=40000),
            tcp(.1, flags=2, seq=99, service=80, port=40001),
            tcp(.2, flags=17, seq=100, service=80, port=40000),
            tcp(.3, flags=2, seq=99, service=80, port=40002)]
    assert run(config, rows)['dropped'] == [False, True, False, False]


def test_new_connection_rate_and_retransmissions():
    config = plan(rule('connections', 'connection_limit', {'dstIP': TARGET, 'proto': 6},
                       rate=1, capacity=1, group_by=['dstIP']))
    rows = [tcp(0, flags=2, seq=99, service=80, port=40000),
            tcp(.1, flags=2, seq=99, service=80, port=40000),
            tcp(.2, flags=2, seq=99, service=80, port=40001),
            tcp(2, flags=2, seq=99, service=80, port=40002)]
    assert run(config, rows)['dropped'] == [False, False, True, False]


def test_packet_rate_per_connection_uses_distinct_buckets():
    config = plan(rule('limit', 'rate_limit', {'proto': 6}, rate=1, capacity=1,
                       group_by=['connection']))
    rows = [tcp(0, port=40000), tcp(.1, port=40000), tcp(.2, port=40001)]
    assert run(config, rows)['dropped'] == [False, True, False]
    udp_config = plan(rule('limit', 'rate_limit', rate=1, capacity=1, group_by=['connection']))
    assert run(udp_config, [udp(), udp(.1), udp(.2, srcPort=40001)])['dropped'] == [False, True, False]


def test_unsupported_protocol_check_is_rejected_before_packets_are_run():
    from verify.effect.models import ModelUnavailable
    with pytest.raises(ModelUnavailable, match='尚未实现协议检查'):
        bind_actions(parse_plan(plan(rule('bad', 'protocol_check', checks=['unknown']))))


def test_rate_switch_accrues_old_rate_until_event_time():
    config = plan(rule('limit', 'rate_limit', rate=1, capacity=10),
                  events=[{'at': 1, 'rule': 'limit', 'operation': 'parameters',
                           'parameters': {'rate': 100}}])
    rows = [udp(0) for _ in range(10)] + [udp(1), udp(1)]
    assert run(config, rows)['dropped'][-2:] == [False, True]


def test_source_authentication_observes_responses_outside_syn_match_and_expires():
    auth = rule('auth', 'source_auth', {'proto': 6, 'tcp_syn': 1, 'tcp_ack': 0},
                challenge={'kind': 'synack', 'ack': 101},
                response_match={'tcp_ack': 1, 'tcp_ack_number': 501}, validity=1)
    rows = [tcp(0, flags=2), {**tcp(.1), 'tcp_ack_number': 501},
            tcp(.2, flags=2), tcp(1.2, flags=2)]
    result = run(plan(auth), rows)
    assert result['dropped'] == [True, False, False, True]
    assert [event['packet_index'] for event in result['emitted_events']] == [0, 3]


def test_session_check_then_dynamic_ban_and_cooldown():
    check = rule('ack', 'tcp_session_check', {'dstIP': TARGET, 'proto': 6, 'tcp_ack': 1},
                 abnormal_count=2, blacklist=True, blacklist_ttl=1)
    rows = [tcp(0, service=80), tcp(.1, service=80), udp(.2), udp(1.2)]
    result = run(plan(check), rows)
    assert result['dropped'] == [True, True, True, False]
    assert result['dropped_by'][2] == 'ack'


def test_fragment_association_reassembly_and_timeout():
    state = FragmentState(timeout=1)
    first = udp(frag=1, frag_id=1, frag_offset=0, fragment_position=1,
                frag_payload_len=8, fragment_payload=b'abcdefgh')
    last = {key: value for key, value in udp(.1).items() if key not in {'srcPort', 'dstPort'}}
    last.update(frag=1, frag_id=1, frag_offset=1, fragment_position=3,
                frag_payload_len=3, fragment_payload=b'ijk')
    state.observe(first)
    joined = state.observe(last)
    assert joined['dstPort'] == 18082
    assert joined['fragment_complete'] and joined['reassembled_payload'] == b'abcdefghijk'
    state.advance(2)
    assert 'dstPort' not in state.observe({**last, 'ts': 2})


def test_fragment_anomaly_can_use_common_rate_control():
    config = plan(rule('fragment', 'fragment_check', {'frag': 1},
                       checks=['fragment_misaligned'], rate=1, capacity=1))
    rows = [udp(i / 10, frag=1, frag_id=i, fragment_position=1, frag_offset=0,
                frag_payload_len=7) for i in range(2)]
    assert run(config, rows)['dropped'] == [False, True]


@pytest.mark.parametrize('protocol', [6, 17, 1])
def test_fragment_family_keeps_legal_fragments(protocol):
    config = plan(rule('fragment', 'fragment_check', {'frag': 1}, checks=['fragment_misaligned']))
    rows = [udp(proto=protocol, frag=1, frag_id=1, fragment_position=1, frag_payload_len=8)]
    assert run(config, rows)['dropped'] == [False]


def test_http_format_and_slow_request():
    config = plan(rule('http', 'http_check', {'proto': 6, 'dstPort': 80},
                       checks=['http_format', 'http_slow'], timeout=1, min_bytes_per_second=100))
    header = b'POST / HTTP/1.1\r\nContent-Length: 1000\r\n\r\n'
    rows = [tcp(0, flags=2, seq=99, service=80),
            tcp(.1, seq=100, service=80, payload=header),
            tcp(2, seq=100 + len(header), service=80, payload=b'x')]
    assert run(config, rows)['dropped'] == [False, False, True]
    malformed = [tcp(0, flags=2, seq=99, service=80),
                 tcp(.1, seq=100, service=80, payload=b'NOT HTTP\r\n\r\n')]
    assert run(config, malformed)['dropped'] == [False, True]


def test_dns_malformed_parsed_from_real_pcap(tmp_path):
    path = tmp_path / 'dns.pcap'
    write_pcap(path, [udp(payload=b'bad', dstPort=53)])
    from verify.inputs.traffic import load_traffic
    rows, _, _ = load_traffic({'window': window_for(path), 'attack': {'name': 'dns'}})
    config = plan(rule('dns', 'dns_check', {'dstPort': 53}, checks=['dns_malformed']))
    assert run(config, rows)['dropped'] == [True]


def test_tls_handshake_timeout_uses_visible_state():
    from verify.tests.test_sequential import hs
    config = plan(rule('tls', 'tls_check', {'proto': 6, 'dstPort': 443},
                       checks=['tls_handshake_timeout'], timeout=1))
    hello = hs(1)
    rows = [tcp(0, flags=2, seq=99), tcp(.1, seq=100, payload=hello),
            tcp(2, seq=100 + len(hello), payload=b'x')]
    assert run(config, rows)['dropped'] == [False, False, True]


def test_shared_protocol_observers_update_once_but_policy_counters_are_separate():
    a = rule('one', 'http_check', {'dstPort': 80}, checks=['http_format'])
    b = rule('two', 'http_slow_post_check', {'dstPort': 80}, concurrent_connections=1,
             content_length_bytes=100, payload_length_bytes=10, packet_number=10)
    for item in (a, b): item.update(state_scope='tcp_observer', observe_at='ingress')
    store, actions = bind_actions(parse_plan(plan(a, b)))
    assert actions[0].states['flows'] is actions[1].states['flows']
    assert actions[0].states['application'] is actions[1].states['application']
    assert 'behavior' not in actions[0].states
    assert 'behavior' in actions[1].states
    row = tcp(0, flags=2, seq=99, service=80, payload=b'abc')
    store.begin(row)
    store.observe_at('ingress', row)
    store.observe_at('ingress', row)
    flow = next(iter(actions[0].states['flows'].connections.values()))
    assert flow['client_payload_bytes'] == 3


def test_ingress_observer_sees_upstream_drops_local_observer_does_not():
    block = rule('block', 'drop', {'proto': 6})
    inspect = rule('http', 'http_check', {'dstPort': 80}, checks=['http_format'])
    inspect.update(observe_at='ingress', state_scope='ingress')
    config = plan(block, inspect)
    policy = parse_plan(config)
    from verify.effect.runtime import execution_rules
    store, actions = bind_actions(policy)
    packet = tcp(0, flags=2, service=80)
    store.begin(packet)
    store.observe_at('ingress', packet)
    assert len(actions[1].states['flows'].connections) == 1
    assert run(config, [packet])['actions']['http']['received_packets'] == 0
    inspect.pop('observe_at')
    result = run(config, [packet])
    assert result['actions']['http']['received_packets'] == 0
    assert all(state['observe_at'] != 'ingress' for state in result['execution']['states'])


def test_shared_meter_is_explicit_and_incompatible_configs_fail():
    a = rule('a', 'rate_limit', {'proto': 17}, rate=1, state_scopes={'bucket': 'quota'})
    b = rule('b', 'rate_limit', {'proto': 17}, rate=1, state_scopes={'bucket': 'quota'})
    store, actions = bind_actions(parse_plan(plan(a, b)))
    assert actions[0].states['bucket'] is actions[1].states['bucket']
    b['parameters']['rate'] = 2
    with pytest.raises(ValueError, match='共享状态'):
        bind_actions(parse_plan(plan(a, b)))


def test_mixed_native_filter_and_limiter_can_cover_different_attacks(tmp_path):
    path = tmp_path / 'mixed.pcap'
    rows = [udp(i * .001, payload=b'A' * 64) for i in range(20)]
    rows += [udp(.1 + i * .001, payload=b'Z' * 64) for i in range(20)]
    rows += [udp(.2, LEGAL, dstPort=53, payload=b'normal')]
    write_pcap(path, rows)
    window = window_for(path, labels={
        '0': lambda ip: ip.p == 17 and bytes(ip.data.data) == b'A' * 64,
        '1': lambda ip: ip.p == 17 and bytes(ip.data.data) == b'Z' * 64})
    context = {'window': window,
               'attacks': [{'name': name, 'min_reduction': .9} for name in ('fixed', 'random')],
               'business': [{'name': 'dns', 'match': {'srcIP': LEGAL}, 'max_loss': 0}]}
    result = _verify(chain(payload_plan(), rate('udp')), context)
    assert result['passed'], result
    assert result['effect']['attacks']['fixed']['model_dropped_samples'] == 20
    assert result['effect']['attacks']['random']['model_dropped_samples'] == 19


def test_configuration_withdrawal_and_stable_priority():
    drop = rule('drop', 'drop', {'proto': 17})
    config = plan(drop, events=[{'at': 1, 'rule': 'drop', 'operation': 'disable'}])
    assert run(config, [udp(), udp(1)])['dropped'] == [True, False]
    a, b = rule('a', 'drop'), rule('b', 'drop')
    a['priority'] = b['priority'] = 10
    assert run(plan(a, b), [udp()])['dropped_by'] == ['a']


def test_configured_whitelist_precedes_generated_dynamic_list():
    white = rule('white', 'exempt', {'srcIP': ATTACK}, valid_from=1, exempt=['*'])
    white.update(priority=1)
    check = rule('ack', 'tcp_session_check', {'proto': 6, 'tcp_ack': 1},
                 blacklist=True, abnormal_count=1)
    result = run(plan(white, check), [tcp(0, service=80), udp(1)])
    assert result['dropped'] == [True, False]
    assert result['execution']['plan_order'][0] == 'white'
