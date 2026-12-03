"""The DNS domain action must keep same-source lawful QNAMEs distinct."""
import socket
from unittest.mock import patch

import dpkt

from verify.pipeline import _verify as verify
from verify.inputs.traffic import dns_fields
from verify.tests.window_fixture import window_for


def _dns_query(name: str, identity: int) -> bytes:
    query = dpkt.dns.DNS(id=identity, qd=[dpkt.dns.DNS.Q(name=name, type=dpkt.dns.DNS_A)])
    udp = dpkt.udp.UDP(sport=42000 + identity, dport=53, data=bytes(query))
    udp.ulen = len(udp)
    ip = dpkt.ip.IP(src=socket.inet_aton('192.168.110.12'),
                    dst=socket.inet_aton('192.168.120.20'), p=17, ttl=64, data=udp)
    ip.len = len(ip)
    ethernet = dpkt.ethernet.Ethernet(src=b'\x02\x00\x00\x00\x00\x01',
                                     dst=b'\x02\x00\x00\x00\x00\x02',
                                     type=dpkt.ethernet.ETH_TYPE_IP, data=ip)
    return bytes(ethernet)


def test_exact_domain_native_plan_separates_same_source_dns(tmp_path):
    pcap = tmp_path/'dns.pcap'
    with pcap.open('wb') as stream:
        writer = dpkt.pcap.Writer(stream)
        for index in range(10):
            writer.writepkt(_dns_query('flood.lab.test', index+1), ts=1000+index*.01)
            writer.writepkt(_dns_query('lab.test', index+101), ts=1000+index*.01+.005)
        writer.close()
    plan = {
        'schema_version': 'kt2-dns-domain-native-plan-1',
        'profile': 'kt2-knowledge-v1', 'target': '192.168.120.20',
        'zone_commands': ['ip address 192.168.120.20 32', 'ddos-mode detect-clean',
                          'anti-ddos dns-request-limit domain-name flood.lab.test max-rate 1'],
        'normalized_actions': [{'action': 'dns_exact_domain_query_limit',
                                'variant': 'exact_domain',
                                'parameters': {'domain': 'flood.lab.test',
                                               'rate_pps_per_cpu': 1}}],
    }
    common = {'srcIP': '192.168.110.12', 'dstIP': '192.168.120.20',
              'proto': 17, 'dstPort': 53, 'dns_query': 1}
    context = {
        'window': window_for(pcap, labels={'0': lambda ip: dpkt.dns.DNS(ip.data.data).qd[0].name == 'flood.lab.test'}),
        'attack': {'name': 'DNS-Query-Flood', 'goal': 'dns_query_limit',
                   'match': {**common, 'dns_qname': 'flood.lab.test'},
                   'min_reduction': .8},
        'business': [{'name': 'same_source_legal_dns',
                      'match': {**common, 'dns_qname': 'lab.test'}, 'max_loss': .01}],
    }
    with patch('verify.inputs.traffic.dns_fields', wraps=dns_fields) as parser, \
         patch('verify.effect.states.application.dns_fields', wraps=dns_fields) as app_parser:
        result = verify(plan, context)
    assert parser.call_count == 20  # Each UDP DNS message is parsed once.
    assert app_parser.call_count == 0
    assert result['passed'] is True
    assert [result[level]['status'] for level in ('range', 'effect')] == [
        'skipped', 'pass']
    bad = {**plan, 'normalized_actions': [{**plan['normalized_actions'][0],
        'parameters': {'domain': 'lab.test', 'rate_pps_per_cpu': 1}}]}
    bad_report = verify(bad, context)
    assert bad_report['passed'] is False
    assert bad_report['range']['status'] == 'fail'  # Metadata disagrees with the native command.
