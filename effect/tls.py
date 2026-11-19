"""Incrementally read TLS 1.2 records from one reassembled TCP direction."""
from __future__ import annotations


class TLSStream:
    def __init__(self):
        self.next_seq = None
        self.pending = {}
        self.buffer = bytearray()
        self.handshake = bytearray()
        self.encrypted = False
        self.events = {}
        self.error = None

    def start(self, seq):
        if self.next_seq is None:
            self.next_seq = seq & 0xffffffff

    def feed(self, seq, payload, stamp):
        if not payload or self.error:
            return
        self.start(seq)
        delta = ((seq - self.next_seq + 2**31) % 2**32) - 2**31
        if delta < 0:
            payload = payload[-delta:]
            seq = self.next_seq
            if not payload:
                return
            delta = 0
        if delta > 0:
            if sum(map(len, self.pending.values())) + len(payload) > 262144:
                self.error = 'TCP reassembly gap exceeds 256 KiB'
            else:
                old = self.pending.get(seq, b'')
                self.pending[seq] = payload if len(payload) > len(old) else old
            return
        self._consume(payload, stamp)
        self.next_seq = (self.next_seq + len(payload)) & 0xffffffff
        while self.pending:
            eligible = [(key, data) for key, data in self.pending.items()
                        if ((key-self.next_seq+2**31) % 2**32)-2**31 <= 0]
            if not eligible:
                break
            key, data = min(eligible, key=lambda item:
                            ((item[0]-self.next_seq+2**31) % 2**32)-2**31)
            del self.pending[key]
            self.feed(key, data, stamp)

    def _consume(self, payload, stamp):
        self.buffer.extend(payload)
        while len(self.buffer) >= 5:
            kind, major = self.buffer[0], self.buffer[1]
            length = int.from_bytes(self.buffer[3:5], 'big')
            if kind not in (20, 21, 22, 23) or major != 3 or length > 18432:
                self.error = 'Invalid or unsupported TLS record'
                return
            if len(self.buffer) < 5 + length:
                return
            body = self.buffer[5:5+length]
            del self.buffer[:5+length]
            if kind == 20:
                self.events.setdefault('ccs', stamp)
                self.encrypted = True
            elif kind == 23:
                self.events.setdefault('appdata', stamp)
            elif kind == 22 and not self.encrypted:
                self.handshake.extend(body)
                while len(self.handshake) >= 4:
                    size = int.from_bytes(self.handshake[1:4], 'big')
                    if size > 262144:
                        self.error = 'TLS handshake exceeds 256 KiB'
                        return
                    if len(self.handshake) < 4 + size:
                        break
                    message = self.handshake[0]
                    names = {1: 'client_hello', 2: 'server_hello', 16: 'client_key_exchange'}
                    if message in names:
                        self.events.setdefault(names[message], stamp)
                    del self.handshake[:4+size]

    @property
    def incomplete_capture(self):
        return bool(self.error or self.pending or self.buffer or self.handshake)

    @property
    def tcp_capture_gap(self):
        # An attacker can intentionally leave a TLS record unfinished. This
        # differs from a missing TCP segment or an invalid TLS framing header.
        return bool(self.error or self.pending)


class TCPPrefix(TLSStream):
    """Reuse causal TCP reassembly for an HTTP header prefix (at most 8 KiB)."""
    def _consume(self, payload, stamp):
        self.buffer.extend(payload[:max(0, 8192 - len(self.buffer))])
