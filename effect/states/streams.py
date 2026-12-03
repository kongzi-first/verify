"""Incrementally read TLS 1.2 records from one reassembled TCP direction."""
from __future__ import annotations
import re


class TLSState:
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


class StreamState(TLSState):
    """Reuse causal TCP reassembly for an HTTP header prefix (at most 8 KiB)."""
    def _consume(self, payload, stamp):
        self.buffer.extend(payload[:max(0, 8192 - len(self.buffer))])


class HTTPStreamState(TLSState):
    """Incremental HTTP/1 framing on the common TCP reassembler.

    Bodies are counted and consumed, so large responses do not occupy the
    header buffer and following requests remain visible on persistent flows.
    """
    def __init__(self, response=False):
        super().__init__()
        self.response = response
        self.current = None
        self.prefix = b''
        self.remaining = 0
        self.chunk_remaining = None
        self.trailers = False
        self.message_count = 0
        self.headers_events, self.complete_events = [], []
        self.last = None
        self.response_methods = []

    def clear_events(self):
        self.headers_events, self.complete_events = [], []

    def _complete(self, stamp):
        self.current['complete_at'] = stamp
        self.last = self.current
        self.complete_events.append(dict(self.current))
        self.current = None
        self.chunk_remaining, self.trailers = None, False

    def finish(self, stamp):
        if self.current is not None and self.remaining == -1:
            self._complete(stamp)

    def _consume(self, payload, stamp):
        self.buffer.extend(payload)
        while self.buffer:
            if self.current is None:
                end = self.buffer.find(b'\r\n\r\n')
                if end < 0:
                    self.prefix = bytes(self.buffer[:8192])
                    return
                raw = bytes(self.buffer[:end + 4])
                del self.buffer[:end + 4]
                self.prefix = raw[:8192]
                lines = raw[:-4].split(b'\r\n')
                first = lines[0].split(b' ')
                try:
                    if self.response:
                        if len(first) < 2 or not re.fullmatch(rb'HTTP/1\.[01]', first[0]): raise ValueError()
                        fields = {'status': int(first[1])}
                    else:
                        if len(first) != 3 or not re.fullmatch(rb'[A-Z]+', first[0]) or not re.fullmatch(rb'HTTP/1\.[01]', first[2]):
                            raise ValueError()
                        fields = {'method': first[0].decode('ascii'), 'uri': first[1].decode('latin1')}
                    headers = {}
                    for line in lines[1:]:
                        name, separator, value = line.partition(b':')
                        if not separator: raise ValueError()
                        name, value = name.strip().lower().decode('ascii'), value.strip().decode('latin1')
                        if name == 'content-length' and name in headers and headers[name] != value: raise ValueError()
                        headers[name] = value
                    length = int(headers['content-length']) if 'content-length' in headers else None
                    if length is not None and length < 0: raise ValueError()
                    chunked = headers.get('transfer-encoding', '').lower().split(',')[-1].strip() == 'chunked'
                    if chunked and length is not None: raise ValueError()
                except (ValueError, UnicodeError):
                    self.error = 'Malformed HTTP header'
                    return
                self.message_count += 1
                self.current = {**fields, 'headers': headers, 'content_length': length,
                                'body_bytes': 0, 'id': self.message_count, 'at': stamp, 'chunked': chunked}
                self.headers_events.append(dict(self.current))
                method = self.response_methods[0] if self.response_methods else None
                empty = self.response and (method == 'HEAD' or fields['status'] < 200 or fields['status'] in {204, 304})
                if self.response and fields['status'] >= 200 and self.response_methods:
                    self.response_methods.pop(0)
                self.remaining = 0 if empty else length if length is not None else -1 if self.response and not chunked else 0
                if not chunked and self.remaining == 0:
                    self._complete(stamp)
                    continue
            if self.current.get('chunked'):
                if self.trailers:
                    if self.buffer.startswith(b'\r\n'):
                        del self.buffer[:2]
                    else:
                        end = self.buffer.find(b'\r\n\r\n')
                        if end < 0: return
                        del self.buffer[:end + 4]
                    self._complete(stamp)
                    continue
                if self.chunk_remaining is None:
                    end = self.buffer.find(b'\r\n')
                    if end < 0: return
                    try: self.chunk_remaining = int(self.buffer[:end].split(b';', 1)[0], 16)
                    except ValueError:
                        self.error = 'Malformed HTTP chunk size'
                        return
                    if self.chunk_remaining < 0:
                        self.error = 'Malformed HTTP chunk size'
                        return
                    del self.buffer[:end + 2]
                    if self.chunk_remaining == 0:
                        self.trailers = True
                        continue
                if len(self.buffer) < self.chunk_remaining + 2: return
                if self.buffer[self.chunk_remaining:self.chunk_remaining + 2] != b'\r\n':
                    self.error = 'Malformed HTTP chunk terminator'
                    return
                self.current['body_bytes'] += self.chunk_remaining
                del self.buffer[:self.chunk_remaining + 2]
                self.chunk_remaining = None
            else:
                size = len(self.buffer) if self.remaining == -1 else min(len(self.buffer), self.remaining)
                self.current['body_bytes'] += size
                self.prefix += bytes(self.buffer[:max(0, 8192 - len(self.prefix))])
                del self.buffer[:size]
                if self.remaining == -1: return
                self.remaining -= size
                if self.remaining == 0: self._complete(stamp)
