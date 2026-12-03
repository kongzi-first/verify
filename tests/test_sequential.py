"""Offline causal action-chain regressions; no sockets or device operations."""
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import socket
import tempfile
import unittest

import dpkt
from verify.deployment import verify_plan
from verify.effect.states import FlowState, ApplicationState
from verify.rules.model import Rule, Policy
from verify.rules.native import parse_plan
from verify.pipeline import _verify as verify
from verify.tests.window_fixture import window_for, inputs_for
from verify.effect.runtime import replay
from verify.inputs.window import _context_from_window as context_from_window

TARGET = '192.168.120.20'
ATTACK = '198.18.0.1'
LEGAL = '192.168.110.10'


def single(action, variant, parameters, commands):
    return {'profile': 'kt2-knowledge-v1', 'target': TARGET,
            'zone_commands': [f'ip address {TARGET} 32', 'ddos-mode detect-clean', *commands],
            'normalized_actions': [{'action': action, 'variant': variant, 'parameters': parameters}]}


def rate(kind='icmp', limit=1):
    variant = {'icmp': 'icmp', 'udp': 'udp_general', 'udp-fragment': 'udp_fragment'}[kind]
    return single('destination_rate_limit', variant,
                  {'native_type': kind, 'limit': limit, 'unit': 'pps' if kind == 'icmp' else 'Kbps'},
                  [f'bandwidth-limit destination-ip type {kind} max-speed {limit}'] +
                  (['bandwidth-limit destination-ip type udp mode strict'] if kind == 'udp' else []))


def tls(variant='incomplete', concurrent=2, count=1, interval=5):
    return single('tls_session_anomaly_check', variant,
                  {'concurrent_connections': concurrent, 'illegal_session_num': count, 'interval_seconds': interval},
                  ['dynamic-blacklist-mode auto', 'anti-ddos dynamic-blacklist action drop',
                   f'anti-ddos tls-flood concurrent-connection alert-number {concurrent}',
                   'anti-ddos https-flood ssl-defend', f'anti-ddos https-flood ssl-defend {variant}-session enable',
                   f'anti-ddos https-flood ssl-defend {variant}-session illegal-session-num {count} interval {interval}'])


def http():
    return single('http_slow_post_check', 'slow_post',
                  {'concurrent_connections': 1, 'content_length_bytes': 100,
                   'payload_length_bytes': 64, 'packet_number': 10},
                  ['dynamic-blacklist-mode auto', 'anti-ddos dynamic-blacklist action drop',
                   'anti-ddos http-flood concurrent-connection alert-number 1',
                   'anti-ddos http-flood slow-attack-check content-length 100 payload-length 64 packet-number 10'])


def payload_plan():
    f, z = 'v2p_f012345abcdef', 'v2p_z012345abcdef'
    return {'filter_name': f, 'zone_name': z, 'global_commands': [],
            'definition_commands': [f'anti-ddos filter name {f} type udp', f'destination-ip ip {TARGET} 32',
                'destination-port equal 18082', 'fragment non', 'packet-length min 92 max 92',
                'fingerprint offset 0 content ' + 'A'*64, 'action drop', 'quit'],
            'activation_commands': [f'ddos-zone name {z}', f'ip address {TARGET} 32', 'ddos-mode detect-clean',
                'anti-ddos filter attack alert-rate 1', f'apply anti-ddos filter name {f} preference 1', 'quit',
                'interface GE0/0/0', 'anti-ddos flow-statistic enable', 'anti-ddos clean enable', 'quit']}


def chain(*plans):
    return {'schema_version': 'kt2-sequential-plan-1',
            'steps': [{'id': f'step{i + 1}', 'plan': plan} for i, plan in enumerate(plans)]}


def tcp(stamp, source=ATTACK, port=40000, *, inbound=True, flags=dpkt.tcp.TH_ACK, seq=100, payload=b'', service=443):
    return {'ts': stamp, 'srcIP': source if inbound else TARGET, 'dstIP': TARGET if inbound else source,
            'srcPort': port if inbound else service, 'dstPort': service if inbound else port,
            'proto': 6, 'frag': 0, 'size': 40+len(payload), 'tcp_seq': seq, 'tcp_flags': flags,
            'tcp_syn': int(bool(flags & dpkt.tcp.TH_SYN)), 'tcp_ack': int(bool(flags & dpkt.tcp.TH_ACK)),
            'tcp_rst': int(bool(flags & dpkt.tcp.TH_RST)), 'payload': payload}


def rec(kind, body):
    return bytes([kind, 3, 3]) + len(body).to_bytes(2, 'big') + body


def hs(kind):
    return rec(22, bytes([kind, 0, 0, 0]))


def tls_rows(source=ATTACK, port=40000, start=0, follow=10, complete=False):
    rows = [tcp(start, source, port, flags=dpkt.tcp.TH_SYN, seq=99),
            tcp(start+.001, source, port, inbound=False, flags=dpkt.tcp.TH_SYN|dpkt.tcp.TH_ACK, seq=199),
            tcp(start+.01, source, port, payload=hs(1)),
            tcp(start+.02, source, port, inbound=False, seq=200, payload=hs(2))]
    seq = 109
    if complete:
        payload = hs(16)+rec(20, b'\x01')
        rows += [tcp(start+.03, source, port, seq=seq, payload=payload),
                 tcp(start+.04, source, port, inbound=False, seq=209, payload=rec(20, b'\x01'))]
        seq += len(payload)
    for index in range(follow):
        payload = (b'\x16\x03\x03\x20\x00' if index == 0 else b'') + b'X'*32
        rows.append(tcp(start+.05+index*.01, source, port, seq=seq, payload=payload))
        seq += len(payload)
    return rows


def policy_actions(*actions):
    return Policy(TARGET, tuple(replace(action, id=f'a{i}') for i, action in enumerate(actions)),
                  'test_explicit_order')


def write_pcap(path, rows):
    with Path(path).open('wb') as stream:
        writer = dpkt.pcap.Writer(stream, linktype=dpkt.pcap.DLT_RAW)
        for row in rows:
            if row['proto'] == 6:
                body = dpkt.tcp.TCP(sport=row['srcPort'], dport=row['dstPort'], flags=row['tcp_flags'],
                                    seq=row['tcp_seq'], data=row.get('payload', b''))
            elif row['proto'] == 17:
                body = dpkt.udp.UDP(sport=row['srcPort'], dport=row['dstPort'], data=row.get('payload', b''))
                body.ulen = len(body)
            else:
                body = b'\x08\x00\x00\x00' + b'x'*8
            packet = dpkt.ip.IP(src=socket.inet_aton(row['srcIP']), dst=socket.inet_aton(row['dstIP']),
                                p=row['proto'], id=row.get('id', 1), data=body)
            writer.writepkt(bytes(packet), ts=1000+row['ts'])


class Parsing(unittest.TestCase):
    def test_flat_multiple_commands(self):
        first, second = rate(), rate('udp')
        plan = deepcopy(first)
        plan['zone_commands'] += second['zone_commands'][2:]
        plan['normalized_actions'] += second['normalized_actions']
        parsed = parse_plan(plan)
        self.assertEqual([p.variant for p in parsed.actions], ['icmp', 'udp_general'])
        self.assertEqual(parsed.order_source, 'normalized_actions_order')

    def test_shared_tls_commands_and_conflicts(self):
        a, b = tls(), tls('empty')
        plan = deepcopy(a)
        plan['zone_commands'] = list(dict.fromkeys(a['zone_commands'] + b['zone_commands'][2:]))
        plan['normalized_actions'] += b['normalized_actions']
        self.assertEqual(len(parse_plan(plan).actions), 2)
        with self.assertRaises(ValueError):
            parse_plan(chain(tls(concurrent=2), tls('empty', concurrent=3)))
        with self.assertRaises(ValueError):
            parse_plan(chain(rate(), rate(limit=2)))

    def test_unknown_extra_and_duplicate_commands_fail(self):
        plan = chain(rate(), rate('udp'))
        for command in ('unknown command', plan['steps'][0]['plan']['zone_commands'][-1]):
            changed = deepcopy(plan)
            changed['steps'][0]['plan']['zone_commands'].append(command)
            with self.assertRaises(ValueError): parse_plan(changed)
        changed = deepcopy(plan)
        changed['steps'][1]['id'] = 'step1'
        with self.assertRaises(ValueError): parse_plan(changed)

    def test_metadata_does_not_override_commands(self):
        plan = rate()
        plan['normalized_actions'][0]['parameters']['limit'] = 2
        with self.assertRaises(ValueError): parse_plan(plan)

    def test_original_single_plan_and_order(self):
        self.assertEqual(parse_plan(rate()).actions[0].action, 'destination_rate_limit')
        p = parse_plan(chain(payload_plan(), rate('udp')))
        self.assertEqual([a.action for a in p.actions], ['static_drop', 'destination_rate_limit'])

    def test_all_supported_standard_families_in_one_flat_plan(self):
        dns = single('dns_source_query_rate_limit', 'query',
                     {'source_query_pps_per_cpu': 100, 'mode': 'on'},
                     ['anti-ddos dns-request-limit source-ip other on max-rate 100'])
        syn = single('tcp_first_packet_discard', 'syn',
                     {'lower_ms': 0, 'upper_ms': 100, 'alert_pps': 2, 'alert_kbps': 200000},
                     ['anti-ddos syn-flood defend alert-rate 2', 'anti-ddos syn-flood defend alert-speed 200000',
                      'anti-ddos first-packet-check syn interval lower-limit 0 upper-limit 100'])
        plans = [rate(), rate('udp'), dns, syn, http(), tls(), tls('empty')]
        plan = deepcopy(plans[0])
        plan['zone_commands'] = list(dict.fromkeys(plan['zone_commands'][:2] +
            [line for p in plans for line in p['zone_commands'][2:]]))
        plan['normalized_actions'] = [a for p in plans for a in p['normalized_actions']]
        self.assertEqual(len(parse_plan(plan).actions), 7)

    def test_fragment_preferences_and_legacy_combo(self):
        first, last = 'fragFirst', 'fragLast'
        defs = []
        for name, position, length in [(first, 'first', 1316), (last, 'last', 728)]:
            defs += [f'anti-ddos filter name {name} type ip', f'destination-ip ip {TARGET} 32',
                     'protocol 1', 'fragment ' + position, f'packet-length min {length} max {length}',
                     'action drop', 'quit']
        plan = {'schema_version': 'huawei-fragment-first-last-v1', 'definition_commands': defs,
                'activation_commands': ['ddos-zone name testZone', f'ip address {TARGET} 32',
                    'ddos-mode detect-clean', 'anti-ddos filter attack alert-rate 1',
                    f'apply anti-ddos filter name {first} preference 7',
                    f'apply anti-ddos filter name {last} preference 3', 'quit',
                    'interface GE0/0/0', 'anti-ddos flow-statistic enable', 'anti-ddos clean enable', 'quit']}
        self.assertEqual(parse_plan(plan).action_ids, (last, first))
        commands = [f'ip address {TARGET} 32', 'ddos-mode detect-clean',
                    'anti-ddos ack-flood defend alert-rate 2', 'anti-ddos ack-flood defend alert-speed 200000',
                    'anti-ddos first-packet-check tcp interval lower-limit 0 upper-limit 100',
                    'anti-ddos syn-ack-flood defend alert-rate 2', 'anti-ddos syn-ack-flood source-detect']
        combo = {'schema_version': 'huawei-ack-synack-combo-v1', 'zone': 'testZone',
                 'zone_commands': commands, 'readback_required': commands,
                 'interface_prerequisites': ['anti-ddos flow-statistic enable', 'anti-ddos clean enable']}
        self.assertEqual(parse_plan(combo).action_ids, ('ack_first_packet', 'synack_source_detect'))


class PacketExecution(unittest.TestCase):
    def test_first_drop_skips_later_bucket_and_reordering_changes_result(self):
        rows = [{'ts': i*.001, 'srcIP': ATTACK, 'dstIP': TARGET, 'proto': 17, 'frag': 0,
                 'ip_len': 92, 'payload_class': 'a64', 'payload': b'A'*64,
                 'fragment_position': 0, 'srcPort': 40000, 'dstPort': 18082, 'size': 92}
                for i in range(20)]
        rows.append({**rows[0], 'ts': .02, 'srcIP': LEGAL, 'payload_class': 'none', 'payload': b'N'*64})
        a = replay(parse_plan(chain(payload_plan(), rate('udp'))), rows)
        b = replay(parse_plan(chain(rate('udp'), payload_plan())), rows)
        self.assertFalse(a['dropped'][-1])
        self.assertTrue(b['dropped'][-1])
        self.assertEqual(a['actions']['step2']['received_packets'], 1)
        self.assertEqual(a['actions']['step2']['skipped_packets'], 20)
        self.assertEqual(sum(r['model_dropped_packets'] for r in a['actions'].values()), sum(a['dropped']))

    def test_time_replenishes_without_rebasing(self):
        rows = [{'ts': t, 'srcIP': ATTACK, 'dstIP': TARGET, 'proto': 1, 'size': 40} for t in [0, .1, 2]]
        result = replay(parse_plan(rate()), rows)
        self.assertEqual(result['dropped'], [False, True, False])

    def test_http_has_no_retroactive_drops(self):
        header = b'POST / HTTP/1.1\r\nContent-Length: 100\r\n\r\n'
        rows = [tcp(0, flags=dpkt.tcp.TH_SYN, seq=99, service=80)]
        seq = 100
        for i, payload in enumerate([header]+[b'x']*9):
            rows.append(tcp(.1+i*.1, seq=seq, payload=payload, service=80)); seq += len(payload)
        full = replay(parse_plan(http()), rows)
        self.assertEqual(full['dropped'], [False]*10+[True])
        self.assertEqual(replay(parse_plan(http()), rows[:-1])['dropped'], full['dropped'][:-1])

    def test_tls_nine_acks_and_tenth_ack(self):
        policy = parse_plan(tls(concurrent=1))
        rows = tls_rows(follow=10)
        prefix = replay(policy, rows[:-1])
        result = replay(policy, rows)
        self.assertFalse(any(prefix['dropped']))
        self.assertEqual(prefix['dropped'], result['dropped'][:-1])
        self.assertTrue(result['dropped'][-1])
        self.assertEqual(result['actions']['action_1']['trigger']['candidate_abnormal_sessions'], 1)
        self.assertFalse(result['evidence_gaps'])

    def test_future_normal_tls_does_not_rewrite_blacklist_history(self):
        policy = parse_plan(tls(concurrent=1))
        rows = tls_rows()
        normal = tls_rows(start=2, port=40001, follow=0, complete=True)
        normal.append(tcp(2.06, port=40001, seq=124, payload=rec(23, b'normal')))
        a, b = replay(policy, rows), replay(policy, rows+normal)
        self.assertEqual(a['dropped'], b['dropped'][:len(rows)])

    def test_shared_blacklist_blocks_other_service(self):
        p = parse_plan(chain(tls(concurrent=1), rate()))
        rows = tls_rows()+[{'ts': 1, 'srcIP': ATTACK, 'dstIP': TARGET, 'proto': 1, 'size': 40}]
        result = replay(p, rows)
        self.assertTrue(result['dropped'][-1])
        self.assertEqual(result['dropped_by'][-1], 'step1')
        self.assertEqual(result['actions']['step2']['candidate_packets'], 0)

    def test_upstream_drop_prevents_tls_observation(self):
        blocker = Rule(TARGET, 'static_drop', 'test', 'test', {'dstIP': TARGET})
        p = policy_actions(blocker, parse_plan(tls(concurrent=1)).actions[0])
        result = replay(p, tls_rows())
        self.assertEqual(result['actions']['a1']['received_packets'], 2)  # only reverse SYNACK/Hello reach it
        self.assertEqual(result['actions']['a1']['trigger']['candidate_abnormal_sessions'], 0)

    def test_empty_requires_complete_handshake(self):
        p = parse_plan(tls('empty', concurrent=1))
        self.assertFalse(any(replay(p, tls_rows())['dropped']))
        self.assertTrue(replay(p, tls_rows(complete=True))['dropped'][-1])

    def test_reused_port_and_out_of_order_tcp(self):
        flows = FlowState(TARGET)
        observer = ApplicationState(flows)
        hello = hs(1)
        rows = [tcp(0, flags=dpkt.tcp.TH_SYN, seq=99), tcp(.1, seq=103, payload=hello[3:]),
                tcp(.2, seq=100, payload=hello[:3])]
        for row in rows:
            flows.observe(row)
            observer.observe(row)
        self.assertTrue(next(iter(observer.connections.values()))['tls_client_hello'])
        row = tcp(2, flags=dpkt.tcp.TH_SYN, seq=999)
        flows.observe(row)
        observer.observe(row)
        self.assertEqual(len(observer.connections), 2)

    def test_equal_timestamps_preserve_capture_order(self):
        rows = tls_rows()
        for row in rows: row['ts'] = 0
        result = replay(parse_plan(tls(concurrent=1)), rows)
        self.assertTrue(result['dropped'][-1])
        self.assertFalse(any(result['dropped'][:-1]))

    def test_dns_buckets_are_per_source(self):
        plan = single('dns_source_query_rate_limit', 'query',
                      {'source_query_pps_per_cpu': 1, 'mode': 'on'},
                      ['anti-ddos dns-request-limit source-ip other on max-rate 1'])
        rows = [{'ts': t, 'srcIP': source, 'dstIP': TARGET, 'proto': 17,
                 'dstPort': 53, 'dns_query': 1, 'size': 60}
                for t, source in [(0, ATTACK), (.01, ATTACK), (.02, LEGAL), (2, ATTACK)]]
        self.assertEqual(replay(parse_plan(plan), rows)['dropped'], [False, True, False, False])

    def test_alert_window_and_source_proxy(self):
        ack = Rule(TARGET, 'tcp_first_packet_discard', 'ack', 'test',
                           {'dstIP': TARGET, 'proto': 6, 'tcp_syn': 0, 'tcp_ack': 1, 'tcp_rst': 0},
                           parameters={'alert_pps': 2, 'alert_kbps': 200000, 'lower_ms': 0, 'upper_ms': 100})
        rows = [tcp(t, port=40000+i) for i, t in enumerate([0, 2, 2.1])]
        self.assertEqual(replay(policy_actions(ack), rows)['dropped'], [False, False, True])
        synack = Rule(TARGET, 'synack_source_detect', 'source_detect', 'test',
                             {'dstIP': TARGET, 'proto': 6, 'tcp_syn': 1, 'tcp_ack': 1, 'tcp_rst': 0},
                             parameters={'alert_pps': 1})
        rows = [tcp(0, inbound=False, flags=dpkt.tcp.TH_SYN),
                tcp(.1, flags=dpkt.tcp.TH_SYN|dpkt.tcp.TH_ACK),
                tcp(.2, port=40001, flags=dpkt.tcp.TH_SYN|dpkt.tcp.TH_ACK)]
        self.assertEqual(replay(policy_actions(synack), rows)['dropped'], [False, False, True])


class EndToEnd(unittest.TestCase):
    def test_multi_attack_context_and_pipeline_entry(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture = Path(tmp)/'input.pcap'
            rows = [{'ts': i*.001, 'srcIP': ATTACK, 'dstIP': TARGET, 'proto': 1, 'id': i} for i in range(20)]
            rows += [{'ts': .1+i*.001, 'srcIP': ATTACK, 'dstIP': TARGET, 'proto': 17,
                      'srcPort': 40000, 'dstPort': 18082, 'payload': b'x'*64, 'id': 100+i} for i in range(20)]
            rows += [{'ts': .3, 'srcIP': LEGAL, 'dstIP': TARGET, 'proto': 17,
                      'srcPort': 53000, 'dstPort': 53, 'payload': b'legal'}]
            write_pcap(capture, rows)
            context = {'window': window_for(capture, labels={
                           '0': lambda ip: ip.p == 1 and ip.src == socket.inet_aton(ATTACK),
                           '1': lambda ip: ip.p == 17 and ip.src == socket.inet_aton(ATTACK)}),
                       'include_packet_trace': True,
                       'attacks': [{'name': 'icmp', 'match': {'srcIP': ATTACK, 'proto': 1},
                                    'goal': 'packet_rate_reduction', 'min_reduction': .8},
                                   {'name': 'udp', 'match': {'srcIP': ATTACK, 'proto': 17},
                                    'goal': 'bandwidth_reduction', 'min_reduction': .8}],
                       'business': [{'name': 'dns', 'match': {'srcIP': LEGAL, 'proto': 17}, 'max_loss': 0}]}
            plan = chain(rate(), rate('udp'))
            result = verify(plan, context)
            self.assertTrue(result['passed'], result)
            self.assertEqual(len(result['effect']['packet_trace']), 41)
            context['window']['attack_info'] = [
                {'attack_type': 'ICMP-Flood', 'protocol': 'ICMP'},
                {'attack_type': 'UDP-Flood', 'protocol': 'UDP'}]
            bridge = verify_plan(plan, **inputs_for(context))
            self.assertEqual(bridge['evidence_refs'][0]['packet_count'], 41)
            self.assertEqual(bridge['verification']['effect']['execution']['action_order'], ['step1', 'step2'])

    def test_malformed_context_is_structured_failure(self):
        for context in [None, {'attacks': []}, {'business': [{'name': 'x'}, {'name': 'x'}]}]:
            result = verify(rate(), context)
            self.assertFalse(result['passed'])

    def test_combined_business_loss_is_rechecked(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'raw.pcap'
            rows = [{'ts': 0, 'srcIP': ATTACK, 'dstIP': TARGET, 'proto': 1},
                    {'ts': .01, 'srcIP': ATTACK, 'dstIP': TARGET, 'proto': 17,
                     'srcPort': 40000, 'dstPort': 18082, 'payload': b'x'*64},
                    {'ts': .05, 'srcIP': LEGAL, 'dstIP': TARGET, 'proto': 1},
                    {'ts': .06, 'srcIP': LEGAL, 'dstIP': TARGET, 'proto': 17,
                     'srcPort': 40000, 'dstPort': 18082, 'payload': b'normal'*10}]
            write_pcap(path, rows)
            context = {'window': window_for(path),
                       'attack': {'name': 'flood', 'goal': 'packet_rate_reduction',
                                  'match': {'srcIP': ATTACK}, 'min_reduction': 0},
                       'business': [{'name': 'normal', 'match': {'srcIP': LEGAL}, 'max_loss': .6}]}
            a = verify(rate(), context)['effect']
            b = verify(rate('udp'), {**context, 'attack': {**context['attack'], 'goal': 'bandwidth_reduction'}})['effect']
            combined = verify(chain(rate(), rate('udp')), context)['effect']
            self.assertEqual((a['status'], b['status']), ('pass', 'pass'))
            self.assertEqual(combined['status'], 'fail')
            self.assertEqual(combined['business']['normal']['model_loss_rate'], 1.)

    def test_multi_label_window_is_rejected_when_incomplete(self):
        window = {'victim_ip': TARGET,
                  'attack_info': [{'attack_type': 'ICMP-Flood', 'protocol': 'ICMP'},
                                  {'attack_type': 'UDP-Flood', 'protocol': 'UDP'}],
                  'attack_detection': {'evidence': {'source_capture': {'path': '/not-present'}}},
                  'suspicious_pcap': {'path': '/not-used-for-multiple-labels'}}
        context = context_from_window(window, {'0': [], '1': []}, [{'name': 'icmp'}, {'name': 'udp'}], [])
        self.assertEqual(len(context['attacks']), 2)
        self.assertTrue(all('pcap' not in a for a in context['attacks']))
        report = verify_plan(chain(rate(), rate('udp')), window=window, suspicious={'0': [], '1': []}, A=context['attacks'], B=[])['verification']
        self.assertFalse(report['passed'])
        self.assertEqual(report['effect']['status'], 'fail')

    def test_mixed_chain_replays_fragments_with_upstream_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'fragments.pcap'
            original = Rule(TARGET, 'static_drop', 'fragment', 'fragment-filter',
                                    {'dstIP': TARGET, 'proto': 253, 'fragment_position': 1,
                                     'ip_len': 36}, parameters={'alert_pps': 1})
            # Runtime decisions and grouping are exercised using actual fragments below.
            from verify.effect.evaluation import _check_loaded
            from verify.inputs.traffic import load_traffic
            from verify.inputs.window import prepare_context
            with path.open('wb') as stream:
                writer = dpkt.pcap.Writer(stream, linktype=dpkt.pcap.DLT_RAW)
                for index, source in enumerate([ATTACK, LEGAL]):
                    for offset, more, payload in [(0, True, b'x'*16), (2, False, b'x'*8)]:
                        packet = dpkt.ip.IP(src=socket.inet_aton(source), dst=socket.inet_aton(TARGET),
                                            p=253, id=index+1, data=payload)
                        packet.offset, packet.mf = offset, more
                        # Make legal first fragment a different length and keep it contiguous.
                        if source == LEGAL:
                            if offset == 0: packet.data = b'x'*24
                            else: packet.offset = 3
                        writer.writepkt(bytes(packet), ts=1000+index*.1+offset*.001)
            context = {'window': window_for(path),
                       'attack': {'name': 'fragment', 'match': {'dstIP': TARGET, 'proto': 253, 'frag': 1},
                                  'packet_profile': {'first_ip_length': 36, 'last_ip_length': 28},
                                  'min_reduction': .5},
                       'business': [{'name': 'normal_frag',
                                     'match': {'dstIP': TARGET, 'srcIP': LEGAL, 'proto': 253, 'frag': 1},
                                     'packet_profile': {'first_ip_length': 44, 'last_ip_length': 28},
                                     'max_loss': 0}]}
            context, capture, markers = prepare_context(context)
            result = _check_loaded(policy_actions(original, parse_plan(rate()).actions[0]),
                                   context, load_traffic(context, capture=capture, markers=markers))
            self.assertEqual(result['status'], 'pass', result)
            self.assertEqual(result['attacks']['fragment']['samples'], 2)
            self.assertEqual(result['business']['normal_frag']['samples'], 2)

    def test_invalid_thresholds_cannot_be_treated_as_numbers(self):
        from verify.inputs.cohorts import fraction
        for value in [True, False, float('nan'), float('inf'), -.1, 1.1, '0.5']:
            self.assertFalse(fraction(value))

    def test_bundled_examples_parse(self):
        root = Path(__file__).resolve().parents[1]
        plan = json.loads((root/'examples/multi.plan.json').read_text())
        self.assertEqual(parse_plan(plan).action_ids, ('icmp_limit', 'udp_limit'))


if __name__ == '__main__':
    unittest.main()
