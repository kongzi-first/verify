"""Actual program dialects retain their ranges and explicit model limitations."""
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest

import pytest

ROOT = Path(__file__).resolve().parents[2] / 'local-knowledge'
if str(ROOT) not in sys.path:sys.path.insert(0, str(ROOT))

udp_plan = pytest.importorskip(
    'v2_udp_business_complement_plan_r1', reason='Requires the external kt2 UDP compiler',
).compile_plan
tcp_plan = pytest.importorskip(
    'v2_tcp_business_complement_plan_r1', reason='Requires the external kt2 TCP compiler',
).compile_plan
ack_plan = pytest.importorskip(
    'v2_ack_episode_observer_lease_r4', reason='Requires the external kt2 ACK compiler',
).compile_plan
from verify.rules.native import parse_plan
from verify.rules.matching import matches
from verify.rules.symbolic import compare_spaces
from verify.deployment import verify_plan
from verify.tests.test_static_filters import filters
from verify.tests.test_sequential import write_pcap, tcp, chain
from verify.tests.window_fixture import window_for

TARGET = '192.168.120.20'
TOKEN = '123456abcdef'


class HarnessDialectTests(unittest.TestCase):
    def test_actual_UDP_complement_preserves_every_port_and_all_protected_holes(self):
        protected = [24670, 57586, 61279]
        policy = parse_plan(udp_plan(TOKEN, protected))
        action = policy.actions[0]
        packet = {'srcIP': '192.168.110.10', 'dstIP': TARGET, 'proto': 17,
                  'dstPort': 18082, 'frag': 0, 'fragment_position': 0}
        for port in range(65536):
            self.assertEqual(matches({**packet, 'srcPort': port}, action.match),
                             port != 0 and port not in protected, port)
        self.assertFalse(matches({**packet, 'srcPort': 20000, 'srcIP': '192.168.110.11'}, action.match))
        self.assertFalse(matches({**packet, 'srcPort': 20000, 'proto': 6}, action.match))

    def test_symbolic_and_packet_models_agree_on_range_boundaries_and_business_holes(self):
        policy = parse_plan(udp_plan(TOKEN, [3000, 4000, 5000]))
        base = {'srcIP': '192.168.110.10', 'dstIP': TARGET, 'proto': 17,
                'dstPort': 18082, 'frag': 0, 'fragment_position': 0}
        for port in (0, 1, 2999, 3000, 3001, 3999, 4000, 4001, 4999, 5000, 5001, 65535):
            expected = port != 0 and port not in (3000, 4000, 5000)
            result = compare_spaces(policy, {**base, 'srcPort': port}, [])
            self.assertEqual(result['attack_inside'] is not None, expected, port)
            self.assertEqual(result['attack_outside'] is None, expected, port)

    def test_UDP_actual_range_is_checked_against_business_instead_of_compiler_metadata(self):
        plan = udp_plan(TOKEN, [3000, 4000, 5000])
        base = {'srcIP': '192.168.110.10', 'dstIP': TARGET, 'proto': 17, 'dstPort': 18082,
                'frag': 0, 'fragment_position': 0}
        business = [{'name': 'protected', 'match': {**base, 'srcPort': 3000}}]
        changed_metadata = deepcopy(plan)
        changed_metadata['protected_source_ports'] = [53]
        changed_metadata['token'] = 'arbitrary metadata'
        self.assertIsNone(compare_spaces(parse_plan(changed_metadata), {**base, 'srcPort': 3001},
                                         business)['business_overlap'][0]['overlap'])
        plan['definition_commands'][5:9] = ['source-port range 1 65535']
        self.assertIsNotNone(compare_spaces(parse_plan(plan), {**base, 'srcPort': 3001},
                                            business)['business_overlap'][0]['overlap'])

    def test_generic_repeated_ports_form_the_same_union(self):
        plan = filters(('generic', 'udp', ['source-port range 1 3000', 'source-port range 4000 5000'], 1))
        rule = parse_plan(plan).actions[0]
        for port, expected in ((1, True), (3000, True), (3001, False), (3999, False), (4000, True), (5000, True)):
            self.assertEqual(matches({'dstIP': TARGET, 'proto': 17, 'srcPort': port}, rule.match), expected)

    def test_actual_TCP_namespace_dialect_uses_same_union_without_source_restriction(self):
        policy = parse_plan(tcp_plan(TOKEN, [47000, 47001, 47002]))
        self.assertNotIn('srcIP', policy.actions[0].match)
        for port, expected in ((1, True), (46999, True), (47000, False), (47001, False), (47002, False), (47003, True)):
            self.assertEqual(matches({'dstIP': TARGET, 'proto': 6, 'dstPort': 80,
                'srcPort': port, 'frag': 0, 'fragment_position': 0}, policy.actions[0].match), expected)

    def test_actual_ACK_active_and_observation_modes_are_parsed_without_inventing_state(self):
        for mode in ('detect-clean', 'detect-only'):
            policy = parse_plan(ack_plan(TOKEN, mode))
            rule = policy.actions[0]
            self.assertEqual(rule.action, 'tcp_ack_session_check')
            self.assertEqual(rule.parameters['ddos_mode'], mode)
            self.assertEqual(rule.parameters['alert_pps'], 500)
            self.assertEqual(rule.parameters['alert_kbps'], 200000)
            self.assertFalse(rule.collateral_checked)

    def test_ACK_metadata_or_extra_commands_cannot_mask_a_different_action(self):
        plan = ack_plan(TOKEN, 'detect-clean');variants = []
        for field, val in (('target', '192.168.120.21'), ('ddos_mode', 'detect-only'), ('dynamic_blacklist', True)):
            value = deepcopy(plan);value[field] = val;variants.append(value)
        value = deepcopy(plan);value['normalized_actions'][0]['parameters']['alert_pps'] = 501;variants.append(value)
        value = deepcopy(plan);value['zone_commands'][-1] = 'anti-ddos ack-flood session-check mode strict';variants.append(value)
        value = deepcopy(plan);value['definition_commands'] = ['action drop'];variants.append(value)
        for value in variants:
            with self.subTest(plan=value), self.assertRaises(ValueError):parse_plan(value)

    def test_missing_prebirth_state_uses_zero_history_and_reports_numeric_effect(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'ACK.pcap'
            write_pcap(path, [tcp(1000, flags=16, service=80)])
            window = window_for(path)
            for plan in (ack_plan(TOKEN, 'detect-clean'),
                         chain(ack_plan(TOKEN, 'detect-clean'), tcp_plan('abcdef123456', [47000]))):
                report = verify_plan(plan, window=window,
                    suspicious=window['attack_detection']['evidence']['suspicious_packet_offsets'],
                    A=[{'name': 'uncreated_ACK', 'match': {'dstIP': TARGET, 'proto': 6, 'tcp_ack': 1}, 'min_reduction': .99}],
                    B=[{'name': 'business', 'match': {'dstIP': TARGET, 'proto': 6, 'dstPort': 80, 'srcPort': 47000}, 'max_loss': .01}])
                value = report['verification']
                self.assertFalse(value['passed'])
                self.assertEqual(value['effect']['status'], 'unknown', value)
                self.assertNotEqual(value['effect']['findings'][0]['code'], 'NATIVE_ACK_SESSION_EFFECT_UNMODELED')
                self.assertEqual(value['effect']['model_reduction'], 0.)


if __name__ == '__main__':unittest.main()
