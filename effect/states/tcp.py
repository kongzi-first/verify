"""Incremental SYN-generation observation shared with the Harness current review.

Packet evidence establishes protocol state, never an authenticated business label.
An orphan ACK cannot create a generation. All timestamps use the capture clock.
"""
from collections import defaultdict
from copy import deepcopy
import math

MASK = 0xffffffff
SCHEMA = 'observed-tcp-generations-2'


def delta(value, origin):
    return (value-origin) & MASK


class ConnectionState:
    def __init__(self, target, state=None, *, idle_timeout=None):
        self.target = target
        self.idle_timeout = idle_timeout
        self.groups = defaultdict(list)
        self.watermark = None
        self.issues = []
        self.latest = {'established': False}
        if state is not None:
            if state.get('schema') != SCHEMA or state.get('target') != target:
                raise ValueError('TCP observer state schema/target differs')
            self.watermark = state['watermark_unix']
            self.issues = list(state['issues'])
            if not isinstance(state['groups'], list):
                raise ValueError('TCP observer groups must be a list')
            for row in state['groups']:
                key = tuple(row['tuple'])
                if len(key) != 4 or key[2] != target or key in self.groups:
                    raise ValueError('Invalid or repeated TCP generation tuple')
                self.groups[key] = deepcopy(row['generations'])
                for g in self.groups[key]:
                    if g['syn_at'] > self.watermark or any(v is not None and v > self.watermark
                            for v in (g['synack_at'], g['established_at'], g['closed_at'])):
                        raise ValueError('TCP initial state contains future events')

    def advance(self, stamp):
        if self.idle_timeout is not None:
            for key, group in list(self.groups.items()):
                for generation in group:
                    last = generation.get('last_at', generation['syn_at'])
                    if generation['closed_at'] is None and stamp - last >= self.idle_timeout:
                        generation['closed_at'] = last + self.idle_timeout
                group[:] = [generation for generation in group if generation['closed_at'] is None or
                            stamp - generation['closed_at'] < self.idle_timeout]
                if not group: del self.groups[key]

    def snapshot(self, watermark=None):
        if watermark is not None and self.watermark is not None and watermark < self.watermark:
            raise ValueError('TCP checkpoint precedes processed packets')
        return {'schema': SCHEMA, 'target': self.target,
                'watermark_unix': self.watermark if watermark is None else watermark,
                'groups': [{'tuple': list(k), 'generations': deepcopy(v)}
                           for k,v in sorted(self.groups.items())], 'issues': list(self.issues)}

    def _problem(self, kind):
        if kind not in self.issues:self.issues.append(kind)

    @staticmethod
    def fitting(g, direction, row):
        origin = g['origins'][direction]
        if origin is None:return False
        position = delta(row['tcp_seq'], origin)
        if position >= 0x80000000 or position > g['ends'][direction]+65535:return False
        peer = g['origins'][1-direction]
        if row['tcp_ack'] and peer is not None:
            ack = delta(row['tcp_ack_number'], peer)
            if ack >= 0x80000000 or ack > g['ends'][1-direction]:return False
        return True

    def feed(self, row):
        self.latest = self._feed(row)
        return self.latest

    def _feed(self, row):
        stamp = row.get('ts_unix', row['ts'])
        if not math.isfinite(stamp) or self.watermark is not None and stamp < self.watermark:
            raise ValueError('TCP observation timestamps must be chronological')
        self.watermark = stamp
        if row.get('proto') != 6 or self.target not in (row.get('srcIP'), row.get('dstIP')):
            return {'established': False, 'reason': 'outside_host_TCP'}
        if row.get('frag') and not row.get('reassembled_datagram'):
            return {'established': False, 'reason': 'awaiting_fragment_reassembly'}
        if not all(k in row for k in ('tcp_seq','tcp_ack_number','tcp_flags','srcPort','dstPort')):
            self._problem('incomplete_TCP_header');return {'established':False,'reason':'incomplete_TCP_header'}
        inbound = row['dstIP'] == self.target; direction = 0 if inbound else 1
        key = ((row['srcIP'],row['srcPort'],row['dstIP'],row['dstPort']) if inbound else
               (row['dstIP'],row['dstPort'],row['srcIP'],row['srcPort']))
        flags = row['tcp_flags'];syn,ack,rst,fin = (bool(flags & bit) for bit in (2,16,4,1))
        group = self.groups.get(key, []);g = None;late = False
        sig = [direction,row['tcp_seq'],row['tcp_ack_number'],flags,
               row.get('payload',b'').hex()]
        if inbound and syn and not ack:
            possible = [v for v in group if v['closed_at'] is None and v['origins'][0] == row['tcp_seq']]
            if len(possible) == 1:g = possible[0]
            elif possible:self._problem('ambiguous_initial_SYN')
            else:
                g = {'origins':[row['tcp_seq'],None],'ends':[1,0],'syn_at':stamp,
                     'synack_at':None,'established_at':None,'closed_at':None,
                     'fin_ends':[None,None],'fin_acked':[False,False],'recent_signatures':[]}
                if key not in self.groups:self.groups[key] = group
                group.append(g)
        elif not inbound and syn and ack:
            possible = [v for v in group if v['closed_at'] is None and
                        row['tcp_ack_number'] == ((v['origins'][0]+1)&MASK)]
            if len(possible) == 1:
                g = possible[0]
                if g['origins'][1] not in (None,row['tcp_seq']):
                    self._problem('conflicting_SYNACK');g = None
                else:
                    g['origins'][1] = row['tcp_seq'];g['ends'][1] = max(g['ends'][1],1)
                    if g['synack_at'] is None:g['synack_at'] = stamp
            else:self._problem('unmatched_or_ambiguous_SYNACK')
        else:
            possible = [v for v in group if v['closed_at'] is None and self.fitting(v,direction,row)]
            if len(possible) == 1:g = possible[0]
            elif len(possible)>1:self._problem('ambiguous_generation')
            else:
                old = [v for v in group if v['closed_at'] is not None and sig in v['recent_signatures']]
                if len(old) == 1:g = old[0];late = True
        established_before = g is not None and g['established_at'] is not None
        if g is not None and not late:
            g['last_at'] = stamp
            if inbound and ack and not syn and g['synack_at'] is not None and g['established_at'] is None and \
                    row['tcp_seq'] == ((g['origins'][0]+1)&MASK) and \
                    row['tcp_ack_number'] == ((g['origins'][1]+1)&MASK):
                g['established_at'] = stamp
            origin = g['origins'][direction]
            if origin is not None:
                end = delta(row['tcp_seq'],origin)+len(row.get('payload',b''))+int(syn)+int(fin)
                if end<0x80000000:g['ends'][direction] = max(g['ends'][direction],end)
                if fin:g['fin_ends'][direction] = end
            peer = g['origins'][1-direction]
            if ack and peer is not None and g['fin_ends'][1-direction] is not None and \
                    delta(row['tcp_ack_number'],peer)>=g['fin_ends'][1-direction]:
                g['fin_acked'][1-direction] = True
            g['recent_signatures'].append(sig);g['recent_signatures'] = g['recent_signatures'][-64:]
            if rst or all(v is not None for v in g['fin_ends']) and all(g['fin_acked']):g['closed_at'] = stamp
        return {'established': bool(g is not None and g['established_at'] is not None),
                'established_before': established_before,'generation_observed':g is not None,
                'reason':'observed_generation' if g is not None else 'no_matching_observed_generation',
                'tuple':list(key),'generation_syn_unix':g['syn_at'] if g else None}
