"""General static CLI rules: symbolic/concrete agreement and real PCAP effects."""
from copy import deepcopy
from pathlib import Path
import socket
import tempfile
import unittest

import dpkt

from verify.rules.matching import matches
from verify.rules.native import parse_plan
from verify.rules.check import _range
from verify.pipeline import _verify as verify
from verify.tests.window_fixture import window_for
from verify.effect.runtime import replay
from verify.rules.symbolic import compare_spaces
from verify.tests.test_sequential import chain, payload_plan, rate

TARGET = '192.168.120.20'


def filters(*blocks):
    """Blocks are (name, type, field commands, preference)."""
    definitions = []
    for name, kind, commands, _ in blocks:
        definitions.extend([f'anti-ddos filter name {name} type {kind}',
                            *commands, 'action drop', 'quit'])
    return {'schema_version': 'huawei-static-filters-v1', 'target': TARGET,
            'definition_commands': definitions,
            'activation_commands': ['ddos-zone name testFilters', f'ip address {TARGET} 32',
                'ddos-mode detect-clean', 'anti-ddos filter attack alert-rate 1',
                *[f'apply anti-ddos filter name {name} preference {preference}'
                  for name, _, _, preference in blocks], 'quit', 'interface GE0/0/0',
                'anti-ddos flow-statistic enable', 'anti-ddos clean enable', 'quit']}


class StaticFilters(unittest.TestCase):
    def test_legacy_template_metadata_does_not_limit_real_filter_commands(self):
        plan = filters(('one', 'udp', ['source-port equal 53', 'source-port equal 65535'], 1),
                       ('two', 'udp', ['source-port equal 0'], 2))
        plan.update(schema='UDP-closed-business-complement-native-plan-1',
                    protected_source_ports=[80], filter_name='one', interface_prerequisites=[])
        # Interface prerequisites belong to device configuration. A filter need
        # not reproduce a fixed two-command interface template to be modeled.
        plan['activation_commands'].remove('anti-ddos flow-statistic enable')
        policy = parse_plan(plan)
        self.assertEqual(len(policy.actions), 2)
        for port in (0, 53, 65535):
            self.assertTrue(any(matches({'dstIP': TARGET, 'proto': 17, 'srcPort': port}, rule.match)
                                for rule in policy.actions))

    def test_mixed_optional_fields_and_device_order(self):
        plan = filters(
            ('udpReflector', 'udp', ['source-ip ip 198.18.1.99 24', 'source-port equal 123',
                                   'destination-port range 1000 2000'], 30),
            ('icmpShape', 'ip', ['protocol 1', 'packet-length min 40 max 40'], 10),
            ('tcpSource', 'tcp', ['source-ip ip 198.18.2.0 24'], 20))
        policy = parse_plan(plan)
        self.assertEqual(policy.action_ids, ('icmpShape', 'tcpSource', 'udpReflector'))
        self.assertEqual(policy.actions[0].match, {'proto': 1, 'ip_len': 40, 'dstIP': TARGET})
        selector = policy.actions[-1].match
        for source, sport, dport, expected in [
                ('198.18.1.1', 123, 1000, True), ('198.18.1.254', 123, 2000, True),
                ('198.18.2.1', 123, 1000, False), ('198.18.1.1', 124, 1000, False),
                ('198.18.1.1', 123, 2001, False)]:
            with self.subTest(source=source, sport=sport, dport=dport):
                packet = {'srcIP': source, 'dstIP': TARGET, 'proto': 17,
                          'srcPort': sport, 'dstPort': dport}
                self.assertEqual(matches(packet, selector), expected)
                space = compare_spaces(policy.actions[-1], packet, [])
                self.assertEqual(space['attack_inside'] is not None, expected)
                self.assertEqual(space['attack_outside'] is None, expected)

    def test_multi_attack_range_report_preserves_device_preferences(self):
        policy = filters(('ruleA', 'udp', ['source-port equal 123'], 70),
                         ('ruleB', 'tcp', [], 30))
        context = {'attacks': [{'name': 'udp', 'goal': 'selective_drop',
                               'match': {'dstIP': TARGET, 'proto': 17, 'srcPort': 123}}]}
        result = {'range': _range(parse_plan(policy), context)}
        self.assertEqual(result['range']['action_order'], ['ruleB', 'ruleA'])
        self.assertEqual(result['range']['rules'],
                         [{'id': 'ruleB', 'priority': 30}, {'id': 'ruleA', 'priority': 70}])

    def test_zone_intersects_broad_or_missing_destination(self):
        policy = parse_plan(filters(('ruleA', 'tcp', ['destination-ip ip 192.168.120.0 24'], 1)))
        self.assertEqual(policy.actions[0].match['dstIP'], TARGET)
        self.assertFalse(matches({'dstIP': '192.168.120.21', 'proto': 6}, policy.actions[0].match))
        wrong = filters(('ruleA', 'tcp', ['destination-ip ip 192.168.121.0 24'], 1))
        with self.assertRaises(ValueError):
            parse_plan(wrong)

    def test_block_list_dialect_from_existing_binder(self):
        plan = filters(('ruleA', 'tcp', ['source-ip ip 198.18.0.0 16'], 1))
        plan['filter_definitions'] = [plan.pop('definition_commands')]
        self.assertEqual(parse_plan(plan).actions[0].match['srcIP'], '198.18.0.0/16')

    def test_existing_source_filter_binder_plan_is_accepted(self):
        # The actual binder's plan shape, including its metadata and two scopes.
        plan = filters(('sourceA', 'tcp', ['source-ip ip 198.18.0.1 32'], 1),
                       ('sourceB', 'tcp', ['source-ip ip 198.18.0.2 32'], 2))
        lines = plan.pop('definition_commands')
        split = lines.index('quit') + 1
        plan['filter_definitions'] = [lines[:split], lines[split:]]
        plan.update(profile='kt2-source-filter-v1', selected_source_ips=['198.18.0.1', '198.18.0.2'])
        self.assertEqual(len(parse_plan(plan).actions), 2)

    def test_exact_flags_include_all_bits_and_share_syn_ack_variables(self):
        policy = parse_plan(filters(('ackOnly', 'tcp', ['tcp-flag 16', 'fragment non'], 1)))
        action = policy.actions[0]
        for flags in range(512):
            packet = {'dstIP': TARGET, 'proto': 6, 'frag': 0, 'fragment_position': 0, 'tcp_flags': flags}
            self.assertEqual(matches(packet, action.match), flags == 16)
        for selector, overlap, complete in [
                ({'proto': 6, 'tcp_ack': 1}, True, False),
                ({'proto': 6, 'tcp_syn': 1}, False, False),
                ({'proto': 6, 'tcp_flags': 16, 'frag': 0}, True, True),
                ({'proto': 6, 'tcp_flags': 17}, False, False)]:
            result = compare_spaces(action, {'dstIP': TARGET, **selector}, [])
            self.assertEqual(result['attack_inside'] is not None, overlap)
            self.assertEqual(result['attack_outside'] is None, complete)
            if result['attack_inside'] is not None:
                self.assertTrue(matches(result['attack_inside'], action.match))

    def test_fragment_positions_are_not_independent_of_frag_bit(self):
        for position, index in [('non', 0), ('first', 1), ('middle', 2), ('last', 3)]:
            policy = parse_plan(filters(('ruleA', 'ip', ['protocol 253', 'fragment ' + position], 1)))
            result = compare_spaces(policy, {'dstIP': TARGET, 'proto': 253,
                                             'fragment_position': index}, [])
            self.assertIsNone(result['attack_outside'])
            selector = policy.actions[0].match
            self.assertTrue(matches({'dstIP': TARGET, 'proto': 253,
                                     'frag': int(index != 0), 'fragment_position': index}, selector))

    def test_rule_count_is_not_an_arbitrary_simulator_limit(self):
        plan = filters(*[(f'filter{i}', 'udp', [f'source-port equal {1000+i}'], i+1) for i in range(32)])
        self.assertEqual(len(parse_plan(plan).actions), 32)
        self.assertEqual(len(parse_plan(chain(plan, rate())).actions), 33)
        too_many = filters(*[(f'filter{i}', 'udp', [f'source-port equal {1000+i}'], i+1) for i in range(33)])
        self.assertEqual(len(parse_plan(too_many).actions), 33)

    def test_redundant_rules_are_valid_and_keep_first_match_attribution(self):
        policy = parse_plan(filters(('second', 'udp', [], 20), ('first', 'udp', [], 10)))
        result = replay(policy, [{'ts': 0., 'dstIP': TARGET, 'srcIP': '198.18.0.1',
                                  'proto': 17, 'frag': 0, 'size': 40}])
        self.assertEqual(result['dropped_by'], ['first'])
        self.assertEqual(result['actions']['second']['received_packets'], 0)

    def test_static_drop_short_circuits_existing_rate_bucket(self):
        block = filters(('sourceBlock', 'udp', ['source-ip ip 198.18.0.1 32'], 1))
        rows = [{'ts': 0., 'dstIP': TARGET, 'srcIP': source, 'proto': 17,
                 'dstPort': 18082, 'srcPort': 40000, 'frag': 0, 'size': 100}
                for source in ('198.18.0.1', '198.18.0.2')]
        # UDP rate=1 Kbps starts with 125 bytes; the second packet survives
        # only if the first packet never reaches the bucket.
        first = replay(parse_plan(chain(block, rate('udp', 1))), rows)
        second = replay(parse_plan(chain(rate('udp', 1), block)), rows)
        self.assertEqual(first['dropped'], [True, False])
        self.assertEqual(second['dropped'], [True, True])

    def test_nonfirst_transport_match_reports_uncertainty(self):
        policy = parse_plan(filters(('udpPort', 'udp', ['source-port equal 123'], 1)))
        row = {'ts': 0., 'dstIP': TARGET, 'srcIP': '198.18.0.1', 'proto': 17,
               'size': 100, 'frag': 1, 'frag_id': 1, 'frag_offset': 8, 'fragment_position': 3}
        simulation = replay(policy, [row])
        self.assertTrue(simulation['evidence_gaps'])

    def test_static_filter_alert_threshold_is_executed(self):
        plan = filters(('sourceBlock', 'tcp', [], 1))
        plan['activation_commands'][3] = 'anti-ddos filter attack alert-rate 100'
        row = {'ts': 0., 'srcIP': '198.18.0.1', 'dstIP': TARGET, 'proto': 6, 'frag': 0, 'size': 40}
        rows = [{**row, 'ts': i / 1000} for i in range(101)]
        result = replay(parse_plan(plan), rows)
        self.assertEqual(result['dropped'], [False] * 99 + [True, True])
        self.assertFalse(result['evidence_gaps'])

    def test_invalid_or_unexplained_commands_are_rejected(self):
        cases = [
            ('udp', ['tcp-flag 16']), ('tcp', ['protocol 17']),
            ('ip', ['protocol 1', 'source-port equal 1']),
            ('tcp', ['source-port equal 65536']), ('udp', ['source-port range 20 10']),
            ('tcp', ['source-ip ip 1.2.3.4 33']), ('tcp', ['tcp-flag 512']),
            ('ip', ['protocol 256']), ('ip', ['packet-length min 50 max 40']),
            ('tcp', ['tcp-flag 16', 'fragment last']), ('ip', ['fragment any']),
            ('udp', ['fingerprint offset -1 content ABCD']), ('ip', ['action permit'])]
        for kind, commands in cases:
            with self.subTest(kind=kind, commands=commands), self.assertRaises(ValueError):
                parse_plan(filters(('ruleA', kind, commands, 1)))

    def test_activation_and_identity_mismatches_are_rejected(self):
        good = filters(('ruleA', 'udp', [], 1), ('ruleB', 'tcp', [], 2))
        changes = [
            ('global_commands', ['unknown command']), ('zone_commands', ['unknown command']),
            ('normalized_actions', [{'action': 'drop'}]), ('target', '192.168.120.21'),
            ('filter_name', 'unknown'), ('zone_name', 'unknown')]
        for key, value in changes:
            with self.subTest(key=key), self.assertRaises(ValueError):
                parse_plan({**good, key: value})
        for old, new in [
                ('preference 2', 'preference 1'), ('name ruleB preference', 'name missing preference'),
                ('anti-ddos clean enable', 'unknown command')]:
            wrong = deepcopy(good)
            wrong['activation_commands'] = [line.replace(old, new) for line in wrong['activation_commands']]
            with self.subTest(old=old), self.assertRaises(ValueError):
                parse_plan(wrong)
        both = {**good, 'filter_definitions': [good['definition_commands']]}
        with self.assertRaises(ValueError):
            parse_plan(both)

    def test_existing_a64_and_fragment_examples_still_parse(self):
        self.assertEqual(parse_plan(payload_plan()).actions[0].action, 'static_drop')
        changed = payload_plan()
        changed['definition_commands'][2] = 'destination-port equal 18083'
        self.assertEqual(parse_plan(changed).actions[0].match['dstPort'], 18083)

    def test_real_capture_same_port_legal_traffic_and_mixed_rules(self):
        plan = filters(
            ('attackSource', 'udp', ['source-ip ip 198.18.0.0 24', 'source-port equal 123',
                                  'destination-port equal 18082'], 8),
            ('icmpShape', 'ip', ['protocol 1', 'packet-length min 40 max 40'], 3))
        with tempfile.TemporaryDirectory() as folder:
            pcap = Path(folder) / 'mixed.pcap'
            with pcap.open('wb') as stream:
                writer = dpkt.pcap.Writer(stream)
                for index in range(20):
                    for source in ('198.18.0.1', '192.168.110.10'):
                        udp = dpkt.udp.UDP(sport=123, dport=18082, data=b'legitimate-or-attack')
                        udp.ulen = len(udp)
                        packet = dpkt.ip.IP(src=socket.inet_aton(source), dst=socket.inet_aton(TARGET),
                                            p=17, data=udp)
                        packet.len = len(packet)
                        frame = dpkt.ethernet.Ethernet(src=b'\x01'*6, dst=b'\x02'*6,
                            type=dpkt.ethernet.ETH_TYPE_IP, data=packet)
                        writer.writepkt(bytes(frame), ts=1000 + index*.01)
                writer.close()
            common = {'dstIP': TARGET, 'proto': 17, 'srcPort': 123, 'dstPort': 18082}
            context = {'window': window_for(pcap),
                'attack': {'name': 'reflection', 'match': {**common, 'srcIP': '198.18.0.1'},
                           'goal': 'selective_drop', 'min_reduction': .99},
                'business': [{'name': 'same_port_legal', 'match': {**common, 'srcIP': '192.168.110.10'},
                              'max_loss': .01}]}
            result = verify(plan, context)
            self.assertEqual([result[level]['status'] for level in ('range', 'effect')],
                             ['pass', 'skipped'])
            self.assertNotIn('EFFECT_PROFILE_MISSING', str(result))
            single = filters(('attackSource', 'udp', ['source-ip ip 198.18.0.0 24',
                              'source-port equal 123', 'destination-port equal 18082'], 8))
            single_result = verify(single, context)
            self.assertEqual(single_result['range']['status'], 'pass')
            self.assertEqual(single_result['effect']['status'], 'skipped')
            # Broaden the source to include legal traffic: business loss must fail.
            harmful = deepcopy(plan)
            harmful['definition_commands'] = [line.replace('198.18.0.0 24', '0.0.0.0 0')
                                              for line in harmful['definition_commands']]
            self.assertEqual(verify(harmful, context)['range']['status'], 'fail')


if __name__ == '__main__':
    unittest.main()
