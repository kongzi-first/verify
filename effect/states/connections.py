"""Packet-observed TCP flows, first-packet history and source authentication."""
from copy import deepcopy
from collections import defaultdict
from ...rules.matching import matches
from .store import group_key


class FlowState:
    """Trace profile for first-packet/application checks, not ACK authentication."""
    def __init__(self, target, idle_timeout=None):
        self.target, self.idle_timeout = target, idle_timeout
        self.connections, self.current = {}, {}
        self.initiated = set()
        self.live_keys = set()
        self.live_by_service = defaultdict(set)
        self.latest = (None, None)

    def advance(self, stamp):
        if self.idle_timeout is not None:
            for state in self.connections.values():
                if state['closed_at'] is None and stamp - state['last_ts'] >= self.idle_timeout:
                    state['closed_at'] = state['last_ts'] + self.idle_timeout
            for key in list(self.live_keys):
                if self.connections[key]['closed_at'] is not None:
                    self.live_keys.discard(key)
                    self.live_by_service[self.connections[key]['port']].discard(key)

    def observe(self, original):
        row = dict(original)
        for field in ('connection', 'first_client_packet', 'tcp_repeat'):
            row.pop(field, None)
        self.latest = (row, None)
        if row.get('frag') and not row.get('reassembled_datagram'): return self.latest
        if row.get('proto') != 6 or 'srcPort' not in row: return self.latest
        inbound = row.get('dstIP') == self.target
        if not inbound and row.get('srcIP') != self.target: return self.latest
        source, port, service = ((row['srcIP'], row['srcPort'], row['dstPort']) if inbound else
                                 (row['dstIP'], row['dstPort'], row['srcPort']))
        flags, seq, stamp = row.get('tcp_flags', 0), row.get('tcp_seq', 0), row['ts']
        base = (source, port, service)
        syn = inbound and flags & 2 and not flags & 16
        if not inbound and flags & 2 and not flags & 16:
            self.initiated.add((row['dstIP'], row['dstPort'], row['srcPort']))
        key = self.current.setdefault(base, base)
        previous = self.connections.get(key)
        if syn and previous and (previous['closed_at'] is not None or
                                 previous['initial_syn_seq'] not in (None, seq)):
            key = (*base, seq, len(self.connections))
            self.current[base] = key
        state = self.connections.setdefault(key, {
            'source': source, 'client_port': port, 'port': service,
            'first_ts': stamp, 'last_ts': stamp, 'first_client': None,
            'syn': False, 'syn_ack': False, 'syn_at': None, 'initial_syn_seq': None,
            'closed_at': None, 'client_signatures': set(),
            'client_payload_packets': 0, 'client_payload_bytes': 0, 'server_payload_bytes': 0})
        row.update(connection=key, inbound=inbound, new_connection=bool(syn and state['syn_at'] is None))
        state['last_ts'] = stamp
        if flags & (1 | 4): state['closed_at'] = stamp
        payload = row.get('payload', b'')
        if inbound:
            if state['first_client'] is None:
                state['first_client'] = stamp
                row['first_client_packet'] = True
            signature = (seq, flags, payload)
            row['tcp_repeat'] = signature in state['client_signatures']
            state['client_signatures'].add(signature)
            if syn:
                state['syn'] = True
                if state['syn_at'] is None: state.update(syn_at=stamp, initial_syn_seq=seq)
            if payload:
                state['client_payload_packets'] += 1
                state['client_payload_bytes'] += len(payload)
                row['new_payload_ack'] = bool(flags & 16 and not row['tcp_repeat'])
        else:
            state['server_payload_bytes'] += len(payload)
            if flags & 2 and flags & 16: state['syn_ack'] = True
        if state['syn'] and state['closed_at'] is None:
            self.live_keys.add(key)
            self.live_by_service[service].add(key)
        else:
            self.live_keys.discard(key)
            self.live_by_service[service].discard(key)
        self.latest = row, state
        return self.latest

    def live(self, port=None):
        return len(self.live_keys if port is None else self.live_by_service[port])


class FirstPacketState:
    def __init__(self):
        self.selected = {}

    def remember(self, connection, row):
        self.selected[connection] = (row.get('tcp_seq'), row.get('tcp_flags'), row['ts'])


class BehaviorState:
    """Per-policy assessment records; protocol facts stay in shared observers."""
    def __init__(self):
        self.records = defaultdict(dict)
        self.sets = defaultdict(set)


class AuthenticationState:
    def __init__(self, timeout=3, validity=60, group_by=None, prefix=None):
        self.timeout, self.validity = timeout, validity
        self.key_config = {'group_by': group_by or ['srcIP'], 'prefix': prefix}
        self.pending, self.verified = {}, {}

    def advance(self, stamp):
        self.pending = {key: value for key, value in self.pending.items() if stamp < value['expires_at']}
        self.verified = {key: until for key, until in self.verified.items() if stamp < until}

    def challenge(self, key, stamp, response_match, challenge):
        self.pending[key] = {'expires_at': stamp + self.timeout,
                             'response_match': deepcopy(response_match), 'challenge': deepcopy(challenge)}

    def accept(self, key, row):
        pending = self.pending.get(key)
        if pending and matches(row, pending['response_match']):
            self.verified[key] = row['ts'] + self.validity
            del self.pending[key]
            return True
        return False

    def observe(self, row):
        self.accept(group_key(row, self.key_config), row)


class TCPAuthenticationState(AuthenticationState):
    """Basic SYN rebound/RST or advanced SYN-ACK/ACK authentication.

    Challenge fields describe simulated output. Input captures must contain
    the matching response; the simulator never invents a client response.
    """
    def __init__(self, timeout=3, validity=60):
        super().__init__(timeout=timeout, validity=validity)
        self.next_sequence = 0

    @staticmethod
    def connection_key(row):
        return tuple(row.get(field) for field in ('srcIP', 'srcPort', 'dstIP', 'dstPort'))

    def start(self, row, mode):
        key = self.connection_key(row)
        sequence = self.next_sequence
        self.next_sequence = (sequence + 1) & 0xffffffff
        ack = (row.get('tcp_seq', 0) + (1 if mode == 'advanced' else 0x80000000)) & 0xffffffff
        event = {'kind': 'tcp_synack_challenge', 'mode': mode, 'at': row['ts'],
                 'srcIP': row['dstIP'], 'dstIP': row['srcIP'],
                 'srcPort': row['dstPort'], 'dstPort': row['srcPort'],
                 'tcp_flags': 18, 'tcp_seq': sequence, 'tcp_ack_number': ack}
        response = ({'tcp_ack': 1, 'tcp_rst': 0, 'tcp_syn': 0, 'tcp_seq': ack,
                     'tcp_ack_number': (sequence + 1) & 0xffffffff} if mode == 'advanced' else
                    {'tcp_rst': 1, 'tcp_seq': ack})
        self.challenge(key, row['ts'], response, event)
        return event

    def observe(self, row):
        if row.get('proto') != 6: return
        key = self.connection_key(row)
        pending = self.pending.get(key)
        if pending and matches(row, pending['response_match']):
            self.verified[row['srcIP']] = row['ts'] + self.validity
            del self.pending[key]
