"""Private post-run truth and two-ended packet counts; never a verifier input."""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
import hashlib
from pathlib import Path
import socket

import dpkt

TARGET = '192.168.120.20'


def read_capture(path, *, server=False):
    from harness_learning_v1.artifacts import reference, read_checked
    path = Path(path)
    transfer = path.with_suffix('.transfer.json')
    if transfer.exists():
        proof = read_checked(reference(transfer))
        if not proof['verified'] or reference(path)['sha256'] != proof['expected_sha256']:
            raise ValueError('Capture transfer digest differs')
    result = []
    with path.open('rb') as stream:
        reader = dpkt.pcap.Reader(stream)
        if reader.datalink() != dpkt.pcap.DLT_EN10MB:
            raise ValueError('Expected an Ethernet capture')
        for stamp, frame in reader:
            ip = dpkt.ethernet.Ethernet(frame).data
            if not isinstance(ip, dpkt.ip.IP):
                continue
            src, dst = socket.inet_ntoa(ip.src), socket.inet_ntoa(ip.dst)
            if dst != TARGET:
                continue
            t = ip.data
            if ip.mf or ip.offset or not isinstance(t, (dpkt.tcp.TCP, dpkt.udp.UDP)):
                raise ValueError('The four experimental services require nonfragment TCP/UDP')
            raw = bytearray(bytes(t))
            offset = 16 if ip.p == 6 else 6
            raw[offset:offset+2] = b'\0\0'
            key = (src, dst, ip.p, ip.id, ip.tos, ip.hl, ip.len, ip.df, bytes(ip.opts).hex(),
                   ip.ttl if server else ip.ttl-1, hashlib.sha256(raw).hexdigest())
            result.append({'at': float(stamp), 'key': key, 'src': src, 'dst': dst,
                'sport': t.sport, 'dport': t.dport, 'body': bytes(t.data), 'proto': ip.p,
                'seq': t.seq if ip.p == 6 else None, 'flags': t.flags if ip.p == 6 else None,
                'transport': bytes(t)})
    return sorted(result, key=lambda r: r['at'])


def occurrence(row):
    return row['key'], round(row['at']*1e6)


def private_truth(kind, source, profile, protocol, folder):
    from harness_learning_v1.artifacts import read_checked, reference
    attack, business = set(), set()
    if kind.startswith('udp'):
        from harness_udp_recurrence_profile_v1 import attack_payload, attack_port
        from v2_udp_namespace_profile_r2 import business_payload
        contracts = {w['business']['source_port']: w['business'] for w in profile['waves']}
        for r in source:
            if r['sport'] in contracts:
                index = int.from_bytes(r['body'][4:8], 'big')
                if r['body'] != business_payload(contracts[r['sport']], index):
                    raise ValueError('Lawful UDP bytes disagree with private truth')
                business.add(occurrence(r))
            else:
                index = int.from_bytes(r['body'][-4:], 'big')
                waves = [w for w in profile['waves'] if 0 <= index < 40000
                         and r['sport'] == attack_port(w, index) and r['body'] == attack_payload(w, index)]
                if len(waves) != 1:
                    raise ValueError('Attack UDP bytes disagree with private truth')
                attack.add(occurrence(r))
    elif kind == 'http':
        receipt = read_checked(reference(folder/'client-receipt.json'))
        first = {}
        for r in source:
            if r['sport'] in profile['business_ports'] and r['src'] in profile['business_sources']:
                business.add(occurrence(r))
            elif r['flags'] & 0x12 == 2:
                first.setdefault((r['src'], r['sport'], r['seq']), r)
        actors = defaultdict(list)
        for r in first.values():
            actors[r['src'], r['sport']].append(r)
        for rows in actors.values():
            rows.sort(key=lambda r: r['at'])
        for attempt in receipt['records']:
            if attempt['phase'] != 'measured' or receipt['channels'][attempt['tag']]['lawful']:
                continue
            rows = actors[attempt['source'], attempt['source_port']]
            times = [r['at'] for r in rows]
            selected = rows[bisect_left(times, attempt['started_Client_unix']-.0001):
                            bisect_right(times, attempt['ended_Client_unix']+.0001)]
            if len(selected) != 1 or occurrence(selected[0]) in attack:
                raise ValueError('An HTTP attempt has no unique actual first SYN')
            attack.add(occurrence(selected[0]))
    else:
        from harness_ack_peer_v1 import packet, minority_sets
        policy = read_checked(protocol['asset_policy_ref'])
        legal = {tuple(r) for r in policy['business_four_tuples']}
        minorities = minority_sets(profile)
        for r in source:
            if (r['src'], r['sport'], r['dst'], r['dport']) in legal:
                business.add(occurrence(r))
                continue
            index = r['seq']-1
            if not 0 <= index < 90000 or not r['flags'] & 16 or r['flags'] & (1|2|4):
                raise ValueError('Unclassified packet in ACK service capture')
            expected = bytearray(bytes(dpkt.ip.IP(packet(index, minorities, profile)).data))
            actual = bytearray(r['transport'])
            expected[16:18] = actual[16:18] = b'\0\0'
            if actual != expected:
                raise ValueError('ACK bytes disagree with private truth')
            attack.add(occurrence(r))
    expected = 120000 if kind.startswith('udp') else 90000 if kind == 'ack' else None
    if expected is not None and len(attack) != expected:
        raise ValueError('Incomplete actual attack population')
    if attack & business:
        raise ValueError('Private attack and business truth overlap')
    return attack, business


def arrival(counts, sent, received):
    """Exact when packet identities are unique; retain bounds for retransmissions."""
    total = lower = upper = 0
    for key, n in counts.items():
        if n > sent[key]:
            raise ValueError('A window contains more copies than the source capture')
        total += n
        lower += max(0, received[key]-(sent[key]-n))
        upper += min(n, received[key])
    return {'samples': total, 'arrived_lower': lower, 'arrived_upper': upper,
            'arrival_bounds': [lower/total, upper/total] if total else None}


def score_window(source, sent, received, attack, business, start, end):
    counts = [Counter(), Counter()]
    for r in source:
        if start <= r['at'] < end:
            identity = occurrence(r)
            if identity in attack:
                counts[0][r['key']] += 1
            if identity in business:
                counts[1][r['key']] += 1
    a, b = [arrival(c, sent, received) for c in counts]
    loss = [1-b['arrival_bounds'][1], 1-b['arrival_bounds'][0]] if b['samples'] else None
    def point(bounds):
        return bounds[0] if bounds and bounds[0] == bounds[1] else None
    return {'attack': a, 'business': b, 'leakage_bounds': a['arrival_bounds'],
            'false_positive_bounds': loss, 'leakage_rate': point(a['arrival_bounds']),
            'false_positive_rate': point(loss), 'metric': 'inbound_packets; HTTP_attack_first_SYN_per_attempt'}


def load_wire(kind, root, arm='defended'):
    from harness_learning_v1.artifacts import read_checked, reference
    root = Path(root); folder = root/arm
    protocol = read_checked(reference(root/'protocol.json'))
    profile = read_checked(protocol['private_profile_ref'])
    trial = read_checked(reference(folder/'result.json'))
    audit_path = folder/'independent-audit.json'
    if audit_path.exists():
        audit = read_checked(reference(audit_path))
        audit['measurement_basis'] = 'original_full_wire_audit'
    else:
        # Legacy per-phase first5010/first501 gates are not prerequisites for
        # measuring the three predeclared time windows. Still validate the whole
        # original capture, actual emitted bytes, business and kernel receipts.
        if (trial.get('status') != 'ready_for_independent_audit' or trial.get('error')
                or trial.get('cleanup_errors') or trial['configuration_before_sha256'] != trial['configuration_after_sha256']):
            raise ValueError('Incomplete source or unproven restoration cannot be recounted')
        if kind.startswith('udp'):
            from harness_learning_v1.udp_audit import wire
            raw = wire(folder, profile)
        elif kind == 'http':
            from harness_learning_v1.http_audit import wire
            raw = wire(folder, profile)
        else:
            from harness_learning_v1.ack_audit import wire
            raw = wire(folder, profile, trial['run_id'])
        audit = {'capture_stats': raw.get('capture_stats', raw.get('stats')),
                 'measurement_basis': 'validated_original_wire_without_legacy_fixed_packet_qualification',
                 'legacy_qualification_granted': False,
                 'legacy_audit_failure_ref': reference(root/'audit-failure.json') if (root/'audit-failure.json').exists() else None}
    names = (['service-client.pcap'], ['service-server.pcap']) if kind.startswith('udp') else (
        (['http-client.pcap'], ['http-server.pcap']) if kind == 'http' else
        (['shared-client-forward.pcap', 'ordinary-client-forward.pcap'],
         ['shared-server-forward.pcap', 'ordinary-server-forward.pcap']))
    source = sorted([r for n in names[0] for r in read_capture(folder/n)], key=lambda r: r['at'])
    server = [r for n in names[1] for r in read_capture(folder/n, server=True)]
    sent, received = Counter(r['key'] for r in source), Counter(r['key'] for r in server)
    if received-sent:
        raise ValueError('Server service packet has no matching source identity/TTL')
    attack, business = private_truth(kind, source, profile, protocol, folder)
    return {'protocol': protocol, 'trial': trial, 'audit': audit, 'source': source,
            'sent': sent, 'received': received, 'attack': attack, 'business': business,
            'kernel_drops': sum(r['kernel_drops'] for r in audit['capture_stats'].values())}
