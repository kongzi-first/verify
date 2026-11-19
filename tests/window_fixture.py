"""Build detector-window manifests around bounded regression captures."""
import hashlib
import socket
from pathlib import Path

import dpkt


def window_for(path, target='192.168.120.20', labels=None):
    path = Path(path).resolve()
    data = path.read_bytes()
    checksum = hashlib.sha256(data).hexdigest()
    with path.open('rb') as stream:
        reader = dpkt.pcap.Reader(stream)
        linktype = reader.datalink()
        labels = labels or {'0': lambda ip: ip.src == socket.inet_aton('198.18.0.1')}
        markers = {label: [] for label in labels}
        count = 0
        records = iter(reader)
        while True:
            offset = stream.tell()
            try:
                _, raw = next(records)
            except StopIteration:
                break
            count += 1
            ip = dpkt.ethernet.Ethernet(raw).data if linktype == 1 else dpkt.ip.IP(raw)
            for label, predicate in labels.items():
                if predicate(ip):
                    markers[label].append(offset)
    return {'schema_version': 'online-window-v4', 'window_id': path.stem,
            'victim_ip': target, 'attack_info': [],
            'capture': {'packet_count': count, 'capture_seconds_limit': 1},
            'attack_detection': {'evidence': {
                'window_id': path.stem, 'victim_ip': target,
                'source_pcap_sha256': checksum, 'source_pcap_size_bytes': len(data),
                'suspicious_packet_offsets': markers,
                'source_capture': {'path': str(path), 'name': path.name,
                                   'size_bytes': len(data), 'sha256': checksum}}}}


def inputs_for(context):
    """Pass the same upstream objects to the sole public verification API."""
    return {'window': context['window'],
            'suspicious': context['window']['attack_detection']['evidence']['suspicious_packet_offsets'],
            'A': context.get('attacks') or [context['attack']], 'B': context['business']}
