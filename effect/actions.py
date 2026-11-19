"""Stateful native actions receiving only packets that reach their pipeline stage."""
from collections import defaultdict, deque
import re
import dpkt
from .traffic_state import TrafficState
from ..rules.matching import matches
from ..rules.fields import TCP_BITS


class Action:
    def __init__(self, identity, policy):
        self.id, self.policy = identity, policy
        self.received = self.candidates = self.direct_dropped = self.blacklist_dropped = 0
        self.trigger = {'triggered': False, 'first_trigger_seconds': None}
        self.gaps = set()
        self.first_seen = None
        self.observer = None
        self.fragment_ports = {}

    def advance(self, stamp):
        pass

    def process(self, row, shared):
        self.received += 1
        self.first_seen = row['ts'] if self.first_seen is None else self.first_seen
        if self.policy.action == 'static_drop' and self.policy.variant == 'filter' and \
                row.get('frag') and row.get('frag_offset', 0) > 0:
            transport = {'srcPort', 'dstPort', *TCP_BITS}
            if transport & self.policy.match.keys() and matches(
                    row, {k: v for k, v in self.policy.match.items() if k not in transport}):
                self.gaps.add('静态过滤器的非首片端口或TCP标志匹配依赖设备分片关联，当前不能确定')
        if row.get('frag'):
            key = (row.get('srcIP'), row.get('dstIP'), row.get('proto'), row.get('frag_id'))
            if row.get('frag_offset') == 0 and 'dstPort' in row:
                self.fragment_ports[key] = (row['ts'], row['srcPort'], row['dstPort'])
            elif 'dstPort' not in row and {'srcPort', 'dstPort'} & self.policy.match.keys():
                old = self.fragment_ports.get(key)
                if old and row['ts'] - old[0] <= 2:
                    row = {**row, 'srcPort': old[1], 'dstPort': old[2]}
                elif matches(row, {k: v for k, v in self.policy.match.items()
                                   if k not in {'srcPort', 'dstPort'}}):
                    self.gaps.add('本动作收到的非首片缺少可确定的端口')
        hit = matches(row, self.policy.match)
        self.candidates += hit
        dropped = self.step(row, hit, shared)
        self.direct_dropped += bool(dropped)
        return bool(dropped)

    def step(self, row, hit, shared):
        if (self.policy.parameters or {}).get('alert_pps', 1) != 1:
            self.gaps.add('静态过滤器仅校准alert-rate=1；当前按命中即丢计算，不能确认设备触发')
        return hit

    def blacklist(self, source, stamp, shared):
        key = (self.policy.target, source)
        shared.setdefault(key, {'at': stamp, 'action_id': self.id})
        self.trigger.setdefault('blacklist_at_seconds', {}).setdefault(source, stamp)

    def report(self, total):
        return {'received_packets': self.received, 'candidate_packets': self.candidates,
                'model_dropped_packets': self.direct_dropped + self.blacklist_dropped,
                'direct_dropped_packets': self.direct_dropped,
                'shared_blacklist_dropped_packets': self.blacklist_dropped,
                'skipped_packets': total - self.received, 'trigger': self.trigger,
                'evidence_gaps': sorted(self.gaps)}


class RateLimit(Action):
    def __init__(self, identity, policy):
        super().__init__(identity, policy)
        self.rate = policy.limit * 1000 / 8 if policy.unit == 'Kbps' else policy.limit
        self.capacity = max(1., float(self.rate))
        self.buckets = {}

    def step(self, row, hit, shared):
        if not hit:
            return False
        key = row['srcIP'] if self.policy.unit == 'pps_per_cpu' else 'destination'
        tokens, previous = self.buckets.get(key, (self.capacity, 0.))
        tokens = min(self.capacity, tokens + max(0, row['ts'] - previous) * self.rate)
        cost = row['size'] if self.policy.unit == 'Kbps' else 1
        drop = tokens < cost
        self.buckets[key] = (tokens if drop else tokens - cost, row['ts'])
        return drop


class Rolling(Action):
    def __init__(self, identity, policy):
        super().__init__(identity, policy)
        self.window, self.window_bytes = deque(), 0
        self.trigger.update(peak_pps=0, peak_kbps=0.)

    def advance(self, stamp):
        while self.window and stamp - self.window[0][0] >= 1:
            self.window_bytes -= self.window.popleft()[1]

    def activate(self, row, hit):
        if hit:
            self.window.append((row['ts'], row['size']))
            self.window_bytes += row['size']
            self.trigger['peak_pps'] = max(self.trigger['peak_pps'], len(self.window))
            self.trigger['peak_kbps'] = max(self.trigger['peak_kbps'], self.window_bytes * 8 / 1000)
            params = self.policy.parameters
            if not self.trigger['triggered'] and (len(self.window) >= params['alert_pps'] or
                    ('alert_kbps' in params and self.window_bytes * 8 / 1000 >= params['alert_kbps'])):
                self.trigger.update(triggered=True, first_trigger_seconds=row['ts'])
        return self.trigger['triggered']


class FirstPacket(Rolling):
    def __init__(self, identity, policy):
        super().__init__(identity, policy)
        self.observer = TrafficState(policy.target)
        self.selected = {}

    def step(self, original, hit, shared):
        row, state = self.observer.feed(original)
        active = self.activate(row, hit)
        if not (active and hit and state is not None):
            return False
        key = row['connection']
        if row.get('first_client_packet'):
            self.selected[key] = (row.get('tcp_seq'), row.get('tcp_flags'), row['ts'])
            return True
        if key in self.selected:
            seq, flags, start = self.selected[key]
            params = self.policy.parameters
            return (seq == row.get('tcp_seq') and flags == row.get('tcp_flags') and
                    params['lower_ms']/1000 <= row['ts'] - start <= params['upper_ms']/1000)
        return False


class Synack(Rolling):
    def __init__(self, identity, policy):
        super().__init__(identity, policy)
        self.initiated = set()

    def step(self, row, hit, shared):
        flags = row.get('tcp_flags', 0)
        if row.get('srcIP') == self.policy.target and row.get('proto') == 6 and \
                'srcPort' in row and flags & dpkt.tcp.TH_SYN and not flags & dpkt.tcp.TH_ACK:
            self.initiated.add((row['dstIP'], row['dstPort'], row['srcPort']))
        self.trigger['observed_initiated_flows'] = len(self.initiated)
        return self.activate(row, hit) and hit and \
            (row.get('srcIP'), row.get('srcPort'), row.get('dstPort')) not in self.initiated


class SessionAction(Action):
    def __init__(self, identity, policy):
        super().__init__(identity, policy)
        self.observer = TrafficState(policy.target)
        self.live = set()
        self.destination_active = False
        self.normal_sources = set()
        self.abnormal = defaultdict(deque)
        self.trigger.update(peak_concurrent_connections=0, destination_first_trigger_seconds=None,
                            candidate_abnormal_sessions=0, blacklist_at_seconds={})

    def connection(self, original, port):
        if original.get('proto') != 6 or (original.get('dstPort') != port and original.get('srcPort') != port):
            return original, None
        row, state = self.observer.feed(original)
        if state is None or state['port'] != port:
            return row, None
        key = row['connection']
        if state['syn_at'] is not None and state['closed_at'] is None:
            self.live.add(key)
        if state['closed_at'] is not None:
            self.live.discard(key)
        peak = max(self.trigger['peak_concurrent_connections'], len(self.live))
        self.trigger['peak_concurrent_connections'] = peak
        if len(self.live) >= self.policy.parameters['concurrent_connections'] and not self.destination_active:
            self.destination_active = True
            self.trigger['destination_first_trigger_seconds'] = row['ts']
        return row, state

    def assess(self, row, state, shared):
        self.trigger['candidate_abnormal_sessions'] += 1
        queue = self.abnormal[state['source']]
        interval = self.policy.parameters.get('interval_seconds', 1)
        while queue and row['ts'] - queue[0] >= interval:
            queue.popleft()
        queue.append(row['ts'])
        if self.destination_active and len(queue) >= self.policy.parameters.get('illegal_session_num', 1):
            self.blacklist(state['source'], row['ts'], shared)
            self.trigger['triggered'] = True
            if self.trigger['first_trigger_seconds'] is None:
                self.trigger['first_trigger_seconds'] = row['ts']
            return True
        return False

    def report(self, total):
        for state in self.observer.connections.values():
            if state.get('tls_capture_gap') or state.get('http_capture_gap'):
                self.gaps.add('本动作可见TCP流存在重组缺口或不支持的协议记录')
            if state.get('tls_client_hello') and not (state['syn'] and state['syn_ack']):
                self.gaps.add('本动作可见ClientHello缺少双向SYN证据')
        return super().report(total)


class TLS(SessionAction):
    def step(self, original, hit, shared):
        row, state = self.connection(original, 443)
        if state is None:
            return False
        source = state['source']
        if state['tls_handshake_complete_at'] is not None and state['tls_application_data']:
            self.normal_sources.add(source)
        anchor = state['tls_client_hello_at'] if self.policy.variant == 'incomplete' else state['tls_handshake_complete_at']
        anchor_new = row.get('new_client_hello') if self.policy.variant == 'incomplete' else row.get('new_handshake_complete')
        if anchor is None or anchor_new or not row.get('inbound') or not row.get('new_payload_ack'):
            return False
        count_key = 'assessed_payload_ack_' + self.policy.variant
        state[count_key] = state.get(count_key, 0) + 1
        if state[count_key] < 10 or state.get('assessed_' + self.policy.variant):
            return False
        complete = state['tls_key_exchange_at'] if self.policy.variant == 'incomplete' else state['tls_application_data_at']
        if state['tls_capture_gap']:
            return False
        state['assessed_' + self.policy.variant] = True
        if complete is not None or source in self.normal_sources:
            return False
        return self.assess(row, state, shared)


class HTTP(SessionAction):
    def __init__(self, identity, policy):
        super().__init__(identity, policy)
        self.candidates_live = set()

    def step(self, original, hit, shared):
        row, state = self.connection(original, 80)
        if state is None:
            return False
        params = self.policy.parameters
        if row.get('inbound') and row.get('payload') and not row.get('tcp_repeat'):
            state['http_small_packets'] += len(row['payload']) < params['payload_length_bytes']
        prefix = state['http_prefix']
        if not state.get('http_candidate') and prefix.startswith(b'POST ') and b'\r\n\r\n' in prefix:
            length = re.search(rb'(?im)^content-length:\s*([0-9]+)\s*$', prefix.split(b'\r\n\r\n', 1)[0])
            if length and int(length.group(1)) >= params['content_length_bytes'] and \
                    state['http_small_packets'] >= params['packet_number'] and not state.get('http_capture_gap'):
                state['http_candidate'] = True
                self.trigger['candidate_abnormal_sessions'] += 1
        key = row['connection']
        if state.get('http_candidate') and state['closed_at'] is None:
            self.candidates_live.add(key)
        else:
            self.candidates_live.discard(key)
        # Preserve the existing simplified model's abnormal-connection threshold,
        # but evaluate it only when those abnormal connections are actually known.
        if len(self.candidates_live) >= params['concurrent_connections']:
            self.destination_active = True
            for candidate in self.candidates_live:
                self.blacklist(self.observer.connections[candidate]['source'], row['ts'], shared)
            self.trigger['triggered'] = True
            if self.trigger['first_trigger_seconds'] is None:
                self.trigger['first_trigger_seconds'] = row['ts']
            return hit and (self.policy.target, row.get('srcIP')) in shared
        return False


def create_action(identity, policy):
    if policy.action == 'tcp_ack_session_check':
        from .ack_action import ACKSessionCheck
        return ACKSessionCheck(identity,policy)
    constructors = {'destination_rate_limit': RateLimit, 'dns_source_query_rate_limit': RateLimit,
                    'dns_exact_domain_query_limit': RateLimit,
                    'tcp_first_packet_discard': FirstPacket, 'synack_source_detect': Synack,
                    'http_slow_post_check': HTTP, 'tls_session_anomaly_check': TLS,
                    'static_drop': Action, 'udp_payload_filter': Action}
    try:
        return constructors[policy.action](identity, policy)
    except KeyError as exc:
        raise ValueError('没有逐包效果模型: ' + policy.action) from exc
