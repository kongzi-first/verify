"""Second, read-only packet recount with an independent capture reader and key.

This checks the report arithmetic; full byte truth, transfer and kernel-drop
proofs remain prerequisites supplied by the main measurement audit.
"""
from collections import Counter, defaultdict
import argparse
import hashlib
import json
from pathlib import Path
import socket

import dpkt


def packets(paths):
    rows = []
    for path in paths:
        with path.open('rb') as stream:
            for stamp, frame in dpkt.pcap.Reader(stream):
                ip = dpkt.ethernet.Ethernet(frame).data
                if not isinstance(ip, dpkt.ip.IP) or socket.inet_ntoa(ip.dst) != '192.168.120.20':
                    continue
                transport = ip.data
                if not isinstance(transport, (dpkt.tcp.TCP, dpkt.udp.UDP)):
                    raise ValueError('Unexpected service protocol')
                raw = bytearray(bytes(transport))
                offset = 16 if ip.p == 6 else 6
                raw[offset:offset+2] = b'\0\0'
                # Deliberately omits TTL/header fields used by the main reader.
                key = (ip.src.hex(), ip.dst.hex(), ip.p, ip.id, hashlib.sha256(raw).hexdigest())
                rows.append((float(stamp), key, socket.inet_ntoa(ip.src), transport.sport,
                             transport.dport, transport.flags if ip.p == 6 else 0,
                             transport.seq if ip.p == 6 else None))
    return sorted(rows, key=lambda row: row[0])


def recount(report_path):
    data = json.loads(Path(report_path).read_text())
    checks, unmeasured = [], []
    for case in data['scenarios']:
        if case['status'] != 'complete':
            unmeasured.append({'scenario': case['scenario'], 'status': case['status'],
                               'reason': case.get('reason')})
            continue
        root = Path(case['original_scenario_folder'])
        folder = root/'defended'
        protocol = json.loads((root/'protocol.json').read_text())
        profile = json.loads(Path(protocol['private_profile_ref']['path']).read_text())
        kind = case['scenario']
        if kind.startswith('udp'):
            names = ['service-client.pcap'], ['service-server.pcap']
            legal_ports = {w['business']['source_port'] for w in profile['waves']}
            legal = lambda row: row[3] in legal_ports
        elif kind == 'http':
            names = ['http-client.pcap'], ['http-server.pcap']
            legal = lambda row: row[2] in profile['business_sources'] and row[3] in profile['business_ports']
        else:
            names = (['shared-client-forward.pcap', 'ordinary-client-forward.pcap'],
                     ['shared-server-forward.pcap', 'ordinary-server-forward.pcap'])
            policy = json.loads(Path(protocol['asset_policy_ref']['path']).read_text())
            tuples = {tuple(t) for t in policy['business_four_tuples']}
            legal = lambda row: (row[2], row[3], '192.168.120.20', row[4]) in tuples
        source, server = [packets([folder/name for name in side]) for side in names]
        sent = Counter(row[1] for row in source)
        arrived = Counter(row[1] for row in server)
        if arrived-sent:
            raise ValueError('Unmatched received packet')
        attack_rows = set()
        if kind == 'http':
            # Match actual measured attempts, excluding retries of the same SYN.
            first, actors = {}, defaultdict(list)
            for row in source:
                if row[5] & 0x12 == 2 and not legal(row):
                    first.setdefault((row[2], row[3], row[6]), row)
            for row in first.values():
                actors[row[2], row[3]].append(row)
            receipt = json.loads((folder/'client-receipt.json').read_text())
            for attempt in receipt['records']:
                if attempt['phase'] != 'measured' or receipt['channels'][attempt['tag']]['lawful']:
                    continue
                selected = [r for r in actors[attempt['source'], attempt['source_port']]
                            if attempt['started_Client_unix']-.0001 <= r[0] <= attempt['ended_Client_unix']+.0001]
                if len(selected) != 1:
                    raise ValueError('No unique emitted HTTP first SYN')
                attack_rows.add(selected[0])
        for episode in case['episodes']:
            for window in episode['post_windows']:
                counts = [Counter(), Counter()]
                for row in source:
                    if not window['start'] <= row[0] < window['end']:
                        continue
                    business = legal(row)
                    attack = row in attack_rows if kind == 'http' else not business
                    if attack:
                        counts[0][row[1]] += 1
                    if business:
                        counts[1][row[1]] += 1
                actual = window['actual']
                for label, counter in zip(('attack', 'business'), counts):
                    numbers = {'samples': sum(counter.values()),
                               'arrived_lower': sum(max(0, arrived[k]-(sent[k]-n)) for k, n in counter.items()),
                               'arrived_upper': sum(min(n, arrived[k]) for k, n in counter.items())}
                    if any(actual[label][k] != v for k, v in numbers.items()):
                        raise ValueError(f'Second recount differs: {kind} {window["name"]} {label}')
                    checks.append({'scenario': kind, 'plan': episode['native_plan_sha256'],
                                   'window': window['name'], 'cohort': label, **numbers})
    return {'passes': bool(checks), 'method': 'Independent reader and reduced packet key; compare raw counts, not rounded rates',
            'checked_cohort_windows': len(checks), 'checks': checks,
            'unmeasured_scenarios_not_claimed_validated': unmeasured}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = recount(args.report)
    with args.output.open('x') as stream:
        json.dump(result, stream, indent=2)
    print(json.dumps({k: v for k, v in result.items() if k != 'checks'}))
