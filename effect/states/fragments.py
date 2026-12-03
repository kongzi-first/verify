"""Fragment association and overlap/alignment checks; no invented transport ports."""
import dpkt


class FragmentState:
    def __init__(self, timeout=2):
        self.timeout = timeout
        self.groups = {}
        self.latest = {}

    def advance(self, stamp):
        self.groups = {key: value for key, value in self.groups.items()
                       if stamp - value['last'] < self.timeout}

    def observe(self, row):
        self.latest = dict(row)
        if not row.get('frag'): return self.latest
        key = tuple(row.get(field) for field in ('srcIP', 'dstIP', 'proto', 'frag_id'))
        group = self.groups.setdefault(key, {'last': row['ts'], 'ports': None, 'parts': [],
                                            'payloads': {}, 'end': None})
        group['last'] = row['ts']
        offset = row.get('frag_offset', 0) * 8
        length = row.get('frag_payload_len', 0)
        if offset == 0 and 'srcPort' in row:
            group['ports'] = row['srcPort'], row['dstPort']
        if group['ports'] and 'srcPort' not in row:
            self.latest['srcPort'], self.latest['dstPort'] = group['ports']
        raw = row.get('fragment_payload', b'')
        duplicate = group['payloads'].get(offset) == raw and (offset, offset + length) in group['parts']
        overlap = not duplicate and any(offset < end and start < offset + length
                                        for start, end in group['parts'])
        group['overlap'] = group.get('overlap', False) or overlap
        group['parts'].append((offset, offset + length))
        if 'fragment_payload' in row: group['payloads'][offset] = row['fragment_payload']
        if row.get('fragment_position') == 3: group['end'] = offset + length
        cursor, assembled = 0, bytearray()
        for start, payload in sorted(group['payloads'].items()):
            if start > cursor: break
            if start + len(payload) > cursor:
                assembled.extend(payload[cursor - start:])
                cursor = start + len(payload)
        self.latest['fragment_complete'] = group['end'] is not None and cursor == group['end']
        if self.latest['fragment_complete']:
            self.latest['reassembled_payload'] = bytes(assembled)
            if not group.get('delivered') and not group['overlap']:
                try:
                    transport = {6: dpkt.tcp.TCP, 17: dpkt.udp.UDP}.get(row.get('proto'))
                    if transport:
                        segment = transport(bytes(assembled))
                        if row.get('proto') == 17 and segment.ulen != len(assembled):
                            raise ValueError('UDP重组长度不一致')
                        if row.get('proto') == 6 and not 20 <= segment.off * 4 <= len(assembled):
                            raise ValueError('TCP重组头长无效')
                        self.latest.update(srcPort=segment.sport, dstPort=segment.dport,
                                           payload=bytes(segment.data), reassembled_datagram=True)
                        if row.get('proto') == 17: self.latest['udp_malformed'] = False
                        if row.get('proto') == 6:
                            self.latest.update(tcp_flags=segment.flags, tcp_seq=segment.seq,
                                tcp_ack_number=segment.ack, tcp_syn=int(bool(segment.flags & 2)),
                                tcp_ack=int(bool(segment.flags & 16)), tcp_rst=int(bool(segment.flags & 4)),
                                tcp_fin=int(bool(segment.flags & 1)))
                    group['delivered'] = True
                except (dpkt.UnpackError, ValueError):
                    self.latest['transport_malformed'] = True
                    if row.get('proto') == 17: self.latest['udp_malformed'] = True
        self.latest['fragment_overlap'] = group['overlap']
        self.latest['fragment_misaligned'] = bool(row.get('fragment_position') in (1, 2) and length % 8)
        return self.latest
