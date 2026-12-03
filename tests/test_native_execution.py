"""Actual native commands must produce packet decisions and state transitions."""
import json
import io
import socket

import pytest
import dpkt

from verify.rules.native import parse_plan
from verify.effect.runtime import replay
from verify.effect.states.streams import HTTPStreamState
from verify.tests.test_native_state_lifecycle import native, udp
from verify.tests.test_sequential import tcp, TARGET, ATTACK, LEGAL, write_pcap
from verify.tests.test_ack_state import packet
from verify.tests.window_fixture import window_for
from verify.deployment import verify_plan
from verify.tests.test_static_filters import filters
from verify.rules.matching import matches
from verify.rules.symbolic import compare_spaces
from verify.inputs.traffic import packets


def request(method='GET', uri='/', body=b'', host='example.test'):
    return (f'{method} {uri} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len(body)}\r\n\r\n'.encode() + body)


def messages(methods, *, source=ATTACK, start=.1, step=.1, port=40000):
    rows, seq = [], 100
    for i, method in enumerate(methods):
        payload = request(method, f'/{i}')
        rows.append(tcp(start + i * step, source=source, port=port, service=80, seq=seq, payload=payload))
        seq += len(payload)
    return rows


def http_plan(command, *, alert=1, global_commands=()):
    commands = command if isinstance(command, list) else [command]
    return parse_plan(native('dynamic-blacklist-mode auto', 'anti-ddos dynamic-blacklist action drop',
        f'anti-ddos http-flood defend alert-request {alert}', *commands, global_commands=list(global_commands)))


def test_native_static_lists_match_masks_exceptions_and_undo():
    base = {'target': TARGET, 'global_commands': [
        'anti-ddos blacklist-item ip 198.18.0.0 255.255.255.0',
        'anti-ddos bypass-item ip 198.18.0.7 32']}
    policy = parse_plan(base)
    rows = [udp(0, source='198.18.0.0'), udp(.1, source='198.18.0.255'),
            udp(.2, source='198.18.1.0'), udp(.3, source='198.18.0.7')]
    assert replay(policy, rows)['dropped'] == [True, True, False, False]
    base['global_commands'] += ['undo anti-ddos bypass-item ip 198.18.0.7 32']
    assert replay(parse_plan(base), [rows[-1]])['dropped'] == [True]
    base['global_commands'] += ['undo anti-ddos blacklist-item ip all']
    base['zone_commands'] = [f'ip address {TARGET} 32', 'ddos-mode detect-clean',
                            'bandwidth-limit destination-ip type icmp max-speed 1']
    assert replay(parse_plan(base), [rows[-1]])['dropped'] == [False]
    removed = parse_plan({'target': TARGET, 'global_commands': ['undo anti-ddos blacklist-item ip all']})
    assert replay(removed, rows)['dropped'] == [False] * len(rows)


def test_undo_blacklist_does_not_remove_whitelist_on_the_same_prefix():
    policy = parse_plan(native('bandwidth-limit destination-ip type icmp max-speed 1', global_commands=[
        f'anti-ddos bypass-item ip {ATTACK} 32', f'anti-ddos blacklist-item ip {ATTACK} 32',
        f'undo anti-ddos blacklist-item ip {ATTACK} 32']))
    assert replay(policy, [udp(0, source=ATTACK, proto=1), udp(.1, source=ATTACK, proto=1)])['dropped'] == [False, False]


def test_native_whitelist_bypasses_rate_without_exempting_other_sources():
    policy = parse_plan(native('bandwidth-limit destination-ip type icmp max-speed 1', global_commands=[
        'anti-ddos bypass-item ip 198.18.0.7 32']))
    rows = [udp(t, source=s, proto=1) for t, s in [(0, '198.18.0.7'), (.01, '198.18.0.7'),
                                                          (.02, '198.18.0.8'), (.03, '198.18.0.8')]]
    assert replay(policy, rows)['dropped'] == [False, False, False, True]


def test_native_dynamic_blacklist_undo_removes_configured_and_maintained_bans():
    add = f'anti-ddos dynamic-blacklist-item ip {ATTACK} time-out 60 zone destination-ip {TARGET}'
    undo = f'undo anti-ddos dynamic-blacklist-item ip {ATTACK} zone destination-ip {TARGET}'
    assert not replay(parse_plan(native(add, undo)), [udp(0, source=ATTACK)])['dropped'][0]
    assert replay(parse_plan(native(undo, add)), [udp(0, source=ATTACK)])['dropped'][0]
    raw = native('dynamic-blacklist-mode auto', 'anti-ddos dynamic-blacklist action drop',
        'anti-ddos http-flood defend alert-request 1',
        'anti-ddos http-flood high-freq-request request-num 1 interval 5')
    initial = replay(parse_plan(raw), messages(['GET', 'GET']))
    assert initial['dropped'] == [False, True]
    raw['global_commands'] = [undo]
    assert not replay(parse_plan(raw), [udp(.3, source=ATTACK)], initial_state=initial['state_after'])['dropped'][0]


def test_native_sequential_chain_rebinds_child_observation_points_and_events():
    from verify.tests.test_sequential import chain, rate
    child = native('anti-ddos http-flood defend alert-request 1',
        'anti-ddos http-flood high-freq-request request-num 1 interval 5',
        execution={'observation_points': {'action_1': 'before:action_1'}},
        events=[{'at': .5, 'rule': 'action_1', 'operation': 'disable'}])
    policy = parse_plan(chain(rate(), child))
    assert policy.actions[1].observe_at == 'before:step2'
    assert policy.events[0]['rule'] == 'step2'
    result = replay(policy, [*messages(['GET', 'GET']), *messages(['GET'], start=.6, port=41000)])
    assert result['dropped'] == [False, True, False]


def test_two_native_port_groups_have_independent_meters():
    policy = parse_plan(native('anti-ddos destination-port name first', 'group-id 10',
        'port-range 100 200', 'source-limit packets-threshold 1', 'quit',
        'anti-ddos destination-port name second', 'group-id 11',
        'port-range 300 400', 'source-limit packets-threshold 1', 'quit'))
    assert replay(policy, [udp(0, dstPort=100), udp(0, dstPort=300), udp(.1, dstPort=100)])['dropped'] == [False, False, True]


def test_native_port_group_source_meter_is_shared_across_the_port_range():
    policy = parse_plan(native('anti-ddos destination-port name service', 'group-id 10',
        'port-range 100 200', 'source-limit packets-threshold 1', 'quit'))
    rows = [udp(0, source=ATTACK, dstPort=100), udp(.1, source=ATTACK, dstPort=200),
            udp(.2, source=LEGAL, dstPort=150), udp(.3, source=ATTACK, dstPort=201)]
    assert replay(policy, rows)['dropped'] == [False, True, False, False]


def test_native_destination_session_rate_counts_syn_generations_once():
    policy = parse_plan(native('anti-ddos destination-ip session-limit protocol tcp max-speed 1'))
    rows = [tcp(0, flags=2), tcp(.01, flags=2), tcp(.02, flags=2, port=40001),
            tcp(1.1, flags=2, port=40002)]
    assert replay(policy, rows)['dropped'] == [False, False, True, False]


def test_native_strict_and_loose_token_policers_differ_on_boundary_packet():
    rows = [udp(0, size=100), udp(0, size=100), udp(0, size=1)]
    def run(mode):
        return replay(parse_plan(native('bandwidth-limit destination-ip type udp max-speed 1',
            'bandwidth-limit destination-ip type udp mode ' + mode)), rows)['dropped']
    assert run('strict') == [False, True, False]
    assert run('loose') == [False, False, True]


def test_connection_num_is_per_source_new_connection_count_not_concurrency():
    policy = parse_plan(native('anti-ddos tcp-connection-flood alert-rate 1',
        'anti-ddos tcp-connection-flood rate-check connection-num 2 interval 5',
        global_commands=['anti-ddos defend blacklist-timeout 1 protocol tcp']))
    rows = [tcp(0, source=ATTACK, service=80, port=40000, flags=2),
            tcp(.01, source=ATTACK, service=80, port=40000, flags=2),  # retransmission
            tcp(.1, source=ATTACK, service=80, port=40000, flags=4),  # close releases concurrency
            tcp(.2, source=ATTACK, service=80, port=40001, flags=2),
            tcp(.3, source=ATTACK, service=80, port=40002, flags=2),
            udp(.4, source=ATTACK), udp(.5, source=LEGAL), udp(61, source=ATTACK)]
    assert replay(policy, rows)['dropped'] == [False, False, False, False, True, True, False, False]
    spaced = [tcp(t, source=ATTACK, service=80, port=40000 + i, flags=2) for i, t in enumerate((0, 1, 5))]
    assert replay(policy, spaced)['dropped'] == [False, False, False]


@pytest.mark.parametrize('mode', ['basic', 'advanced'])
def test_native_syn_auth_requires_matching_response_and_expires(mode):
    policy = parse_plan(native('anti-ddos syn-flood defend alert-rate 1',
        'anti-ddos syn-flood source-detect' + (' mode advanced' if mode == 'advanced' else ''),
        global_commands=['anti-ddos source-ip detect aging-time 60']))
    syn = tcp(0, source=ATTACK, service=80, flags=2, seq=100)
    first = replay(policy, [syn])
    event = first['emitted_events'][0]
    response = tcp(.1, source=ATTACK, service=80, flags=16 if mode == 'advanced' else 4,
                   seq=event['tcp_ack_number'])
    response['tcp_ack_number'] = (event['tcp_seq'] + 1) & 0xffffffff
    wrong = {**response, 'ts': .05, 'tcp_seq': response['tcp_seq'] + 1}
    saved = json.loads(json.dumps(first['state_after']))
    unverified = replay(policy, [wrong, {**syn, 'ts': .06}], initial_state=saved)
    assert unverified['dropped'][-1]
    verified = replay(policy, [response, {**syn, 'ts': .2, 'srcPort': 40001},
                              {**syn, 'ts': 61, 'srcPort': 40002}], initial_state=saved)
    assert verified['dropped'] == [False, False, True]
    assert first['dropped'] == [True]


def test_native_ack_auto_delay_and_strict_mode_use_same_session_observer():
    commands = ['anti-ddos ack-flood defend alert-rate 1', 'anti-ddos ack-flood session-check enable']
    rows = [packet(t, port=51000 + i) for i, t in enumerate((0, .5, 1, 1.5, 2))]
    strict = replay(parse_plan(native(*commands, 'anti-ddos ack-flood session-check mode strict')), rows)
    auto = replay(parse_plan(native(*commands, 'anti-ddos ack-flood session-check mode auto start-delay 2')), rows)
    assert strict['dropped'] == [True] * 5
    assert auto['dropped'] == [False, False, False, False, True]


def test_native_ack_loose_failure_threshold_is_read_from_global_command():
    policy = parse_plan(native('anti-ddos ack-flood session-check alert-rate 1', global_commands=[
        'anti-ddos ack-flood check-times-setting fail-times 1 retransfer-times 100 ok-times 2']))
    rows = [packet(0), packet(.1, seq=0xffffffff), packet(.2, seq=0xfffffffe)]
    assert replay(policy, rows)['dropped'] == [False, False, True]


def test_native_ack_loose_learns_existing_flow_without_creating_strict_handshake():
    policy = parse_plan(native('anti-ddos ack-flood session-check alert-rate 1', global_commands=[
        'anti-ddos ack-flood check-times-setting fail-times 1 ok-times 2']))
    result = replay(policy, [packet(i / 10, seq=100 + i, payload=b'x') for i in range(10)])
    assert not any(result['dropped'])
    strict_state = next(state for state in result['state_after']['__states__'] if state['kind'] == 'connections')
    assert strict_state['data']['type'] == 'dict'
    from verify.effect.models import bind_actions
    _, actions = bind_actions(policy, result['state_after'])
    assert not actions[0].states['connections'].groups
    assert actions[0].states['behavior'].records['verified_until']


def test_native_ack_auto_does_not_treat_two_separate_bursts_as_sustained_attack():
    policy = parse_plan(native('anti-ddos ack-flood session-check alert-rate 1',
        'anti-ddos ack-flood session-check mode auto start-delay 2'))
    assert replay(policy, [packet(0), packet(10)])['dropped'] == [False, False]


@pytest.mark.parametrize('variant, methods', [('post', ['GET', 'POST', 'POST']), ('other', ['GET', 'PUT', 'HEAD'])])
def test_native_method_ratios_have_strict_threshold_and_count_requests(variant, methods):
    policy = http_plan(f'anti-ddos http-flood {variant}-method-check illegal-ratio 50 request-number 1 interval 5 cycle-number 1')
    rows = messages(methods)
    rows += [udp(.5, source=ATTACK), udp(.6, source=LEGAL)]
    assert replay(policy, rows)['dropped'] == [False, False, True, True, False]


def test_http_consecutive_periods_are_not_multiple_packets_in_one_period():
    policy = http_plan('anti-ddos http-flood post-method-check illegal-ratio 50 request-number 1 interval 1 cycle-number 2')
    rows = messages(['POST'] * 5, start=.1, step=.1)
    assert not any(replay(policy, rows)['dropped'])
    rows = messages(['POST'] * 5)
    for row, ts in zip(rows, (.1, .2, 1.1, 1.2, 2.0)): row['ts'] = ts
    assert replay(policy, rows)['dropped'] == [False, False, False, False, True]


@pytest.mark.parametrize('arrival, dropped', [(2, True), (30, True), (62, False), (100, False)])
def test_completed_http_periods_apply_timed_bans_even_without_another_http_packet(arrival, dropped):
    policy = http_plan('anti-ddos http-flood post-method-check illegal-ratio 50 request-number 1 interval 1 cycle-number 2',
                       global_commands=['anti-ddos defend blacklist-timeout 1 protocol http'])
    rows = messages(['POST'] * 4)
    for row, ts in zip(rows, (.1, .2, 1.1, 1.2)): row['ts'] = ts
    result = replay(policy, [*rows, udp(arrival, source=ATTACK)])
    assert result['dropped'] == [False] * 4 + [dropped]


def test_http_period_timer_obeys_mode_change_before_its_deadline():
    raw = native('dynamic-blacklist-mode auto', 'anti-ddos dynamic-blacklist action drop',
        'anti-ddos http-flood defend alert-request 1',
        'anti-ddos http-flood post-method-check illegal-ratio 50 request-number 1 interval 1 cycle-number 2',
        events=[{'at': 1.5, 'rule': 'action_1', 'operation': 'parameters', 'parameters': {'ddos_mode': 'detect-only'}}])
    rows = messages(['POST'] * 4)
    for row, ts in zip(rows, (.1, .2, 1.1, 1.2)): row['ts'] = ts
    assert not any(replay(parse_plan(raw), [*rows, udp(2, source=ATTACK)])['dropped'])


@pytest.mark.parametrize('parameters', [{}, {'valid_until': 1.5}, {'valid_from': 2.5}])
def test_http_disabled_or_out_of_validity_period_does_not_replay_old_bans(parameters):
    from dataclasses import replace
    policy = http_plan('anti-ddos http-flood post-method-check illegal-ratio 50 request-number 1 interval 1 cycle-number 2')
    rule = policy.actions[0]
    rule = replace(rule, parameters={**rule.parameters, **parameters})
    events = (() if parameters else (
        {'at': 1.5, 'rule': rule.id, 'operation': 'disable'},
        {'at': 2.5, 'rule': rule.id, 'operation': 'enable'}))
    policy = replace(policy, actions=(rule,), events=events)
    rows = messages(['POST'] * 4)
    for row, ts in zip(rows, (.1, .2, 1.1, 1.2)): row['ts'] = ts
    assert not any(replay(policy, [*rows, udp(2, source=ATTACK), udp(3, source=ATTACK)])['dropped'])


def test_http_high_frequency_counts_complete_headers_once_on_keepalive():
    policy = http_plan('anti-ddos http-flood high-freq-request request-num 2 interval 5')
    original = messages(['GET'] * 3)
    rows = [original[0], {**original[0], 'ts': .11}, original[1], original[2]]
    assert replay(policy, rows)['dropped'] == [False, False, False, True]


def test_native_http_checks_share_message_observations_but_not_policy_statistics():
    raw = native('dynamic-blacklist-mode auto', 'anti-ddos dynamic-blacklist action drop',
        'anti-ddos http-flood defend alert-request 1',
        'anti-ddos http-flood high-freq-request request-num 100 interval 5',
        'anti-ddos http-flood post-method-check illegal-ratio 50 request-number 1 interval 5 cycle-number 1')
    result = replay(parse_plan(raw), messages(['GET', 'POST', 'POST']))
    states = result['execution']['states']
    assert sum(item['kind'] == 'application' for item in states) == 1
    assert sum(item['kind'] == 'flows' for item in states) == 1
    assert sum(item['kind'] == 'statistics' for item in states) == 2
    assert result['dropped'] == [False, False, True]
    assert result['dropped_by'][-1] == 'action_2'


def test_http_body_strings_and_split_headers_are_not_extra_requests():
    policy = http_plan('anti-ddos http-flood high-freq-request request-num 2 interval 5')
    payload = request('POST', body=b'GET /fake HTTP/1.1\r\n\r\n')
    cut = len(payload) // 2
    rows = [tcp(.1, service=80, seq=100, payload=payload[:cut]),
            tcp(.2, service=80, seq=100 + cut, payload=payload[cut:]),
            tcp(.3, service=80, seq=100 + len(payload), payload=request('GET'))]
    assert not any(replay(policy, rows)['dropped'])


def test_http_large_resource_uses_response_and_never_rewrites_earlier_decisions():
    policy = http_plan('anti-ddos http-flood large-resource resource-size 1 illegal-ratio 50 min-number 1 interval 5')
    payload = request('GET', '/large')
    rows = [tcp(.1, service=80, seq=100, payload=payload),
            tcp(.2, service=80, inbound=False, seq=200, payload=b'HTTP/1.1 200 OK\r\nContent-Length: 2048\r\n\r\n'),
            tcp(.3, service=80, seq=100 + len(payload), payload=payload)]
    assert replay(policy, rows)['dropped'] == [False, False, True]
    assert not replay(policy, rows[:1])['dropped'][0]


def test_multiple_body_messages_count_abnormal_connections_not_every_packet():
    policy = http_plan(['anti-ddos http-flood illegal-session-check multi-method-check illegal-session-num 1 interval 5',
                        'anti-ddos http-flood illegal-session-check multi-method-check enable'])
    payload = request('POST', body=b'A\r\n') + request('PUT', body=b'B\r\n')
    rows = [tcp(.1, service=80, port=40000, payload=payload),
            tcp(.2, service=80, port=40001, payload=payload)]
    rows += messages(['GET', 'GET'], source=LEGAL, start=.3, port=41000)
    assert replay(policy, rows)['dropped'] == [False, True, False, False]


def test_http_stream_frames_chunked_and_pipelined_requests():
    stream = HTTPStreamState()
    chunked = b'POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nGET\r\n0\r\n\r\n'
    stream.feed(100, chunked + request('PUT'), 0)
    assert [item['method'] for item in stream.headers_events] == ['POST', 'PUT']
    assert len(stream.complete_events) == 2


def test_repeated_native_filter_fields_are_unions_with_and_between_fields():
    raw = filters(('addresses', 'tcp', ['source-ip ip 198.18.0.4 32', 'source-ip ip 198.18.0.5 32',
        'destination-port equal 80', 'destination-port equal 443', 'tcp-flag 2', 'tcp-flag 16', 'fragment non'], 1))
    policy = parse_plan(raw)
    for source, port, flags, expected in [('198.18.0.4', 80, 2, True), ('198.18.0.5', 443, 16, True),
        ('198.18.0.6', 80, 2, False), ('198.18.0.4', 81, 2, False), ('198.18.0.4', 80, 18, False)]:
        row = tcp(0, source=source, service=port, flags=flags)
        row['fragment_position'] = 0
        assert matches(row, policy.actions[0].match) is expected
    assert compare_spaces(policy, {'dstIP': TARGET, 'proto': 6, 'srcIP': '198.18.0.4',
                                  'dstPort': 80, 'tcp_flags': 2, 'frag': 0, 'fragment_position': 0}, [])['attack_outside'] is None


def test_nested_transport_match_binds_fragment_association():
    policy = parse_plan({'schema_version': 'state-match-action-1', 'target': TARGET, 'rules': [
        {'id': 'ports', 'action': 'drop', 'match': {'dstIP': TARGET, 'proto': 17,
            'any': [{'dstPort': 80}, {'dstPort': 443}]}}]})
    rows = [udp(0, dstPort=80, frag=1, frag_id=7, frag_offset=0, fragment_position=1,
                frag_payload_len=8), udp(.1, frag=1, frag_id=7, frag_offset=1,
                fragment_position=3, frag_payload_len=8)]
    rows[1].pop('srcPort')
    rows[1].pop('dstPort')
    assert replay(policy, rows)['dropped'] == [True, True]


def test_native_global_icmp_fragment_defense_obeys_configured_scope():
    policy = parse_plan({'target': TARGET, 'global_commands': ['firewall defend icmp-fragment enable']})
    assert replay(policy, [udp(proto=1, frag=1), udp(.1, proto=1, frag=0), udp(.2, proto=17, frag=1)])['dropped'] == [True, False, False]


def test_native_udp_anomaly_uses_wire_header_fields_without_classification_labels():
    stream = io.BytesIO()
    writer = dpkt.pcap.Writer(stream, linktype=dpkt.pcap.DLT_RAW)
    for i, declared_length in enumerate((9, 12)):
        segment = dpkt.udp.UDP(sport=40000, dport=80, data=b'abcd', ulen=declared_length)
        ip = dpkt.ip.IP(src=socket.inet_aton(ATTACK), dst=socket.inet_aton(TARGET), p=17, data=segment)
        writer.writepkt(bytes(ip), ts=i / 10)
    rows = packets(stream.getvalue())
    policy = parse_plan(native('anti-ddos udp-malformed-flood alert-rate 1'))
    assert replay(policy, rows)['dropped'] == [True, False]


def test_new_configuration_event_schedule_is_not_skipped_by_a_saved_index():
    raw = native('bandwidth-limit destination-ip type icmp max-speed 1', events=[
        {'at': 0, 'rule': 'action_1', 'operation': 'parameters', 'parameters': {'rate': 10}}])
    first = replay(parse_plan(raw), [udp(0, proto=1, ts_unix=1000)])
    raw['events'][0]['parameters']['rate'] = 1
    second = replay(parse_plan(raw), [udp(0, proto=1, ts_unix=1001), udp(.1, proto=1, ts_unix=1001.1)],
                    initial_state=first['state_after'])
    assert second['dropped'] == [False, True]


def test_http_behavior_and_partial_stream_survive_json_continuation():
    policy = http_plan('anti-ddos http-flood high-freq-request request-num 2 interval 5')
    payload = request('GET')
    rows = [tcp(0, service=80, seq=100, payload=payload[:20]),
            tcp(.1, service=80, seq=120, payload=payload[20:]),
            tcp(.2, service=80, seq=100 + len(payload), payload=payload),
            tcp(.3, service=80, seq=100 + len(payload) * 2, payload=payload)]
    first = replay(policy, rows[:1])
    second = replay(policy, rows[1:], initial_state=json.loads(json.dumps(first['state_after'])))
    whole = replay(policy, rows)
    assert first['dropped'] + second['dropped'] == whole['dropped'] == [False, False, False, True]
    assert second['state_after'] == whole['state_after']


def test_native_http_full_public_verification_produces_numeric_effect(tmp_path):
    plan = native('dynamic-blacklist-mode auto', 'anti-ddos dynamic-blacklist action drop',
        'anti-ddos http-flood defend alert-request 1',
        'anti-ddos http-flood high-freq-request request-num 2 interval 5')
    rows = messages(['GET'] * 12)
    rows += messages(['GET'], source=LEGAL, start=1.4, port=41000)
    path = tmp_path / 'native-http.pcap'
    write_pcap(path, rows)
    W = window_for(path)
    result = verify_plan(plan, window=W, suspicious=W['attack_detection']['evidence']['suspicious_packet_offsets'],
        A=[{'name': 'http', 'min_reduction': .8}], B=[{'name': 'normal', 'match': {'srcIP': LEGAL}, 'max_loss': 0}])
    assert result['verification']['passed'], result['verification']['effect']
    assert result['verification']['effect']['model_reduction'] == pytest.approx(10 / 12)
