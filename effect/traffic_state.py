"""Causal per-observer state for generic packet action models."""
from __future__ import annotations

from collections import defaultdict, deque
import dpkt
from .tls import TLSStream, TCPPrefix


class TrafficState:
    """Only feed packets actually received by this observer. Never reads future rows."""
    def __init__(self, target: str, *, retain_history: bool = False):
        self.target = target
        self.retain_history = retain_history
        self.connections = {}
        self.current_connections = {}
        self.streams = {}
        self.fragments = {}
        self.windows = {name: deque() for name in
                        ('all', 'tcp', 'syn', 'ack', 'udp', 'udp_fragment', 'icmp', 'other')}
        self.window_bytes = dict.fromkeys(self.windows, 0)
        self.peaks = {name: {'pps': 0, 'kbps': 0.0} for name in self.windows}
        self.dns_windows = defaultdict(deque)
        self.dns_peak = defaultdict(int)
        self.dns_count = 0
        self.first_ts = self.last_ts = None

    def feed(self, original: dict) -> tuple[dict, dict | None]:
        row = dict(original)
        for field in ('connection', 'first_client_packet', 'tcp_repeat', 'fragment_ports'):
            row.pop(field, None)
        stamp = row['ts']
        if self.first_ts is None:
            self.first_ts = stamp
        self.last_ts = stamp
        if row.get('frag'):
            key = (row.get('srcIP'), row.get('dstIP'), row.get('proto'), row.get('frag_id'))
            old = self.fragments.get(key)
            if row.get('frag_offset') == 0 and 'dstPort' in row:
                self.fragments[key] = (stamp, row['srcPort'], row['dstPort'])
            elif old and stamp - old[0] <= 2.0:
                row['fragment_ports'] = old[1:]
        if row.get('dstIP') == self.target:
            proto, flags = row.get('proto'), row.get('tcp_flags', 0)
            classes = ['all']
            if proto == 6:
                classes += ['tcp']
                if flags & dpkt.tcp.TH_SYN and not flags & dpkt.tcp.TH_ACK:
                    classes += ['syn']
                if flags & dpkt.tcp.TH_ACK and not flags & dpkt.tcp.TH_RST:
                    classes += ['ack']
            elif proto == 17:
                classes += ['udp'] + (['udp_fragment'] if row.get('frag') else [])
            else:
                classes += ['icmp' if proto == 1 else 'other']
            for name in classes:
                queue = self.windows[name]
                while queue and stamp - queue[0][0] >= 1:
                    self.window_bytes[name] -= queue.popleft()[1]
                queue.append((stamp, row['size']))
                self.window_bytes[name] += row['size']
                self.peaks[name]['pps'] = max(self.peaks[name]['pps'], len(queue))
                self.peaks[name]['kbps'] = max(self.peaks[name]['kbps'], self.window_bytes[name]*8/1000)
            if row.get('dns_query'):
                self.dns_count += 1
                queue = self.dns_windows[row['srcIP']]
                while queue and stamp - queue[0] >= 1:
                    queue.popleft()
                queue.append(stamp)
                self.dns_peak[row['srcIP']] = max(self.dns_peak[row['srcIP']], len(queue))
        if row.get('proto') != 6 or 'srcPort' not in row:
            return row, None
        inbound = row.get('dstIP') == self.target
        if inbound:
            source, port, service = row['srcIP'], row['srcPort'], row['dstPort']
        elif row.get('srcIP') == self.target:
            source, port, service = row['dstIP'], row['dstPort'], row['srcPort']
        else:
            return row, None
        base = (source, port, service)
        flags, seq = row.get('tcp_flags', 0), row.get('tcp_seq', 0)
        syn = inbound and flags & dpkt.tcp.TH_SYN and not flags & dpkt.tcp.TH_ACK
        key = self.current_connections.setdefault(base, base)
        previous = self.connections.get(key)
        if syn and previous and previous['initial_syn_seq'] is not None and previous['initial_syn_seq'] != seq:
            key = (*base, seq, len(self.connections))
            self.current_connections[base] = key
        state = self.connections.setdefault(key, {
            'source': source, 'client_port': port, 'port': service,
            'first_ts': stamp, 'last_ts': stamp, 'first_client': None,
            'syn': False, 'syn_ack': False, 'syn_at': None, 'initial_syn_seq': None,
            'closed_at': None, 'client_signatures': set(), 'client_repeats': 0,
            'client_events': [], 'client_payload_lengths': [], 'client_payload_packets': 0,
            'client_payload_bytes': 0, 'server_payload_bytes': 0, 'http_prefix': b'',
            'http_small_packets': 0, 'tls_payload_ack_times': [],
            'tls_client_hello': False, 'tls_server_hello': False,
            'tls_client_key_exchange': False, 'tls_application_data': False,
            'tls_client_hello_at': None, 'tls_key_exchange_at': None,
            'tls_application_data_at': None, 'tls_handshake_complete_at': None,
            'tls_capture_gap': False, 'tls_unfinished_record': False,
        })
        row.update(connection=key, inbound=inbound)
        state['last_ts'] = stamp
        payload = row.get('payload', b'')
        if flags & (dpkt.tcp.TH_FIN | dpkt.tcp.TH_RST) and state['closed_at'] is None:
            state['closed_at'] = stamp
        if inbound:
            if state['first_client'] is None:
                state['first_client'] = stamp
                row['first_client_packet'] = True
            signature = (seq, flags, payload)
            row['tcp_repeat'] = signature in state['client_signatures']
            state['client_repeats'] += row['tcp_repeat']
            state['client_signatures'].add(signature)
            if self.retain_history:
                state['client_events'].append((stamp, seq, flags))
            if syn:
                state.update(syn=True, initial_syn_seq=seq)
                if state['syn_at'] is None:
                    state['syn_at'] = stamp
            if payload:
                state['client_payload_packets'] += 1
                state['client_payload_bytes'] += len(payload)
                if self.retain_history:
                    state['client_payload_lengths'].append(len(payload))
                row['new_payload_ack'] = bool(flags & dpkt.tcp.TH_ACK and not row['tcp_repeat'])
                if service == 443 and row['new_payload_ack'] and self.retain_history:
                    state['tls_payload_ack_times'].append(stamp)
        else:
            state['server_payload_bytes'] += len(payload)
            if flags & dpkt.tcp.TH_SYN and flags & dpkt.tcp.TH_ACK:
                state['syn_ack'] = True
        if service in (80, 443):
            factory = TLSStream if service == 443 else TCPPrefix
            streams = self.streams.setdefault(key, (factory(), factory()))
            stream = streams[0 if inbound else 1]
            if flags & dpkt.tcp.TH_SYN:
                stream.start(seq + 1)
            stream.feed(seq + bool(flags & dpkt.tcp.TH_SYN), payload, stamp)
            client, server = streams
            if service == 80:
                state['http_prefix'] = bytes(client.buffer)
                state['http_capture_gap'] = client.tcp_capture_gap
            else:
                old_hello = state['tls_client_hello']
                old_complete = state['tls_handshake_complete_at']
                ce, se = client.events, server.events
                state.update(
                    tls_client_hello='client_hello' in ce, tls_server_hello='server_hello' in se,
                    tls_client_key_exchange='client_key_exchange' in ce,
                    tls_application_data='appdata' in ce,
                    tls_client_hello_at=ce.get('client_hello'),
                    tls_key_exchange_at=ce.get('client_key_exchange'),
                    tls_application_data_at=ce.get('appdata'),
                    tls_handshake_complete_at=(max(ce['ccs'], se['ccs'], ce['client_key_exchange'])
                        if 'client_key_exchange' in ce and 'ccs' in ce and 'ccs' in se else None),
                    tls_capture_gap=client.tcp_capture_gap or server.tcp_capture_gap,
                    tls_unfinished_record=bool(client.buffer or server.buffer or client.handshake or server.handshake))
                row['new_client_hello'] = state['tls_client_hello'] and not old_hello
                row['new_handshake_complete'] = state['tls_handshake_complete_at'] is not None and old_complete is None
        return row, state

    def snapshot(self):
        return {'duration': (self.last_ts - self.first_ts) if self.first_ts is not None else 0,
                'peaks': self.peaks, 'dns_count': self.dns_count,
                'dns_peak': dict(self.dns_peak), 'connections': self.connections}
