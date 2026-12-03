"""SYN rate-only syntax can be screened without inventing a packet-effect model."""
from copy import deepcopy
import unittest
import tempfile
from pathlib import Path
from verify.tests.test_sequential import write_pcap, tcp
from verify.tests.window_fixture import window_for

from verify.rules.native import parse_plan
from verify.pipeline import _verify as verify

TARGET = '192.168.120.20'


def candidate():
    return {
        'profile': 'kt2-knowledge-v1', 'target': TARGET,
        'zone_commands': [f'ip address {TARGET} 32', 'ddos-mode detect-clean',
                          'anti-ddos syn-flood defend alert-rate 50',
                          'anti-ddos syn-flood defend alert-speed 50000'],
        'normalized_actions': [{'action': 'tcp_syn_rate_defend',
                                'variant': 'target_rate_only',
                                'parameters': {'alert_pps': 50, 'alert_kbps': 50000}}],
    }


def context(goal='syn_rate_defend'):
    return {'attack': {'name': 'Spoofed-Common-SYN-Flood', 'goal': goal,
                       'match': {'dstIP': TARGET, 'proto': 6, 'tcp_syn': 1,
                                 'tcp_ack': 0, 'dstPort': 80},
                       'min_reduction': .99},
            'business': [{'name': 'http_get',
                          'match': {'dstIP': TARGET, 'proto': 6, 'dstPort': 80},
                          'max_loss': .01}]}


class SynRateOnlyTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name)/'syn.pcap'
        write_pcap(path, [tcp(1000, flags=2, service=80)])
        self.window = window_for(path)

    def context(self, goal='syn_rate_defend'):
        return {'window': self.window, **context(goal)}

    def test_exact_command_has_unknown_effect(self):
        plan = candidate()
        parsed = parse_plan(plan)
        self.assertEqual((parsed.actions[0].action, parsed.actions[0].variant),
                         ('tcp_syn_rate_defend', 'target_rate_only'))
        report = verify(plan, self.context())
        self.assertEqual(report['range']['status'], 'skipped')
        self.assertNotIn('semantics', report)
        self.assertFalse(report['passed'])
        self.assertEqual(report['effect']['status'], 'unknown')
        self.assertEqual(report['effect']['findings'][0]['code'],
                         'NATIVE_SYN_RATE_EFFECT_UNMODELED')

    def test_extra_first_packet_command_is_rejected(self):
        plan = candidate()
        plan['zone_commands'].append(
            'anti-ddos first-packet-check syn interval lower-limit 500 upper-limit 4000')
        with self.assertRaises(ValueError):
            parse_plan(plan)

    def test_parameter_mismatch_rejected_and_goal_mapping_removed(self):
        plan = candidate()
        plan['normalized_actions'][0]['parameters']['alert_pps'] = 51
        with self.assertRaises(ValueError):
            parse_plan(plan)
        report = verify(candidate(), self.context('first_packet_check'))
        self.assertNotIn('semantics', report)
        self.assertEqual(report['effect']['status'], 'unknown')


if __name__ == '__main__':
    unittest.main()
