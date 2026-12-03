"""Application observations composed with shared TCP flow state."""
from .streams import TLSState, StreamState, HTTPStreamState
from collections import deque
from ...inputs.traffic import dns_fields


class ApplicationState:
    def __init__(self, flows, services=None):
        self.flows = flows
        self.services = {int(port): protocol for port, protocol in
                         (services or {80: 'http', 443: 'tls', 53: 'dns'}).items()}
        self.connections, self.streams = {}, {}
        self.resources = {}
        self.latest = (None, None)

    def observe(self, original):
        row, flow = self.flows.latest
        self.latest = row, None
        if 'payload' in row and row.get('proto') == 17 and row.get('dstPort') == 53 and (
                not row.get('frag') or row.get('reassembled_datagram')) and 'dns_malformed' not in row:
            row.update(dns_fields(row['payload']))
        if flow is None: return self.latest
        key, service = row['connection'], flow['port']
        state = self.connections.setdefault(key, {
            'http_prefix': b'', 'http_capture_gap': False, 'http_request_complete': False,
            'tls_client_hello': False, 'tls_server_hello': False, 'tls_client_key_exchange': False,
            'tls_application_data': False, 'tls_client_hello_at': None, 'tls_key_exchange_at': None,
            'tls_application_data_at': None, 'tls_handshake_complete_at': None,
            'tls_capture_gap': False, 'tls_unfinished_record': False,
            'http_pending': deque(), 'http_response_requests': {}, 'http_requests': 0})
        protocol = self.services.get(service)
        if protocol:
            if key not in self.streams:
                self.streams[key] = ((HTTPStreamState(), HTTPStreamState(response=True)) if protocol == 'http' else
                                     (TLSState(), TLSState()) if protocol == 'tls' else (StreamState(), StreamState()))
            streams = self.streams[key]
            if protocol == 'http':
                for item in streams: item.clear_events()
                streams[1].response_methods = [item['method'] for item in state['http_pending']]
            stream = streams[0 if row['inbound'] else 1]
            flags, seq = row.get('tcp_flags', 0), row.get('tcp_seq', 0)
            if flags & 2: stream.start(seq + 1)
            stream.feed(seq + bool(flags & 2), row.get('payload', b''), row['ts'])
            client, server = streams
            if protocol == 'http':
                if flags & (1 | 4): stream.finish(row['ts'])
                state.update(http_prefix=client.prefix, http_capture_gap=bool(client.pending or server.pending),
                             http_request_complete=client.current is None and client.last is not None,
                             http_malformed=bool(client.error or server.error))
                requests, responses = [], []
                for request in client.headers_events:
                    resource = (request['headers'].get('host', ''), request['uri'])
                    request = {**request, 'connection': key, 'source': flow['source'],
                               'resource': resource, 'resource_size': self.resources.get(resource)}
                    state['http_pending'].append(request)
                    state['http_requests'] += 1
                    requests.append(request)
                for response in server.headers_events:
                    if response['status'] < 200: continue
                    if state['http_pending']:
                        request = state['http_pending'].popleft()
                        state['http_response_requests'][response['id']] = request
                        responses.append({**response, 'request': request, 'size': response['content_length']})
                for response in server.complete_events:
                    request = state['http_response_requests'].pop(response['id'], None)
                    if request is not None:
                        responses.append({**response, 'request': request, 'size': response['content_length']
                                          if response['content_length'] is not None else response['body_bytes']})
                for response in responses:
                    if response['size'] is not None:
                        self.resources[response['request']['resource']] = response['size']
                row.update(http_requests=requests, http_responses=responses,
                           http_new_requests=len(requests), http_connection_requests=state['http_requests'])
            elif protocol == 'dns' and row.get('inbound'):
                data = bytes(client.buffer)
                cursor = state.get('dns_cursor', 0)
                while len(data) >= cursor + 2 and len(data) >= cursor + 2 + int.from_bytes(data[cursor:cursor + 2], 'big'):
                    size = int.from_bytes(data[cursor:cursor + 2], 'big')
                    row.update(dns_fields(data[cursor + 2:cursor + 2 + size]))
                    cursor += 2 + size
                state['dns_cursor'] = cursor
            elif protocol == 'tls':
                old_hello, old_complete = state['tls_client_hello'], state['tls_handshake_complete_at']
                ce, se = client.events, server.events
                state.update(
                    tls_client_hello='client_hello' in ce, tls_server_hello='server_hello' in se,
                    tls_client_key_exchange='client_key_exchange' in ce, tls_application_data='appdata' in ce,
                    tls_client_hello_at=ce.get('client_hello'), tls_key_exchange_at=ce.get('client_key_exchange'),
                    tls_application_data_at=ce.get('appdata'),
                    tls_handshake_complete_at=(max(ce['ccs'], se['ccs'], ce['client_key_exchange'])
                        if 'client_key_exchange' in ce and 'ccs' in ce and 'ccs' in se else None),
                    tls_capture_gap=client.tcp_capture_gap or server.tcp_capture_gap,
                    tls_malformed=bool(client.error or server.error),
                    tls_unfinished_record=bool(client.buffer or server.buffer or client.handshake or server.handshake))
                row['new_client_hello'] = state['tls_client_hello'] and not old_hello
                row['new_handshake_complete'] = state['tls_handshake_complete_at'] is not None and old_complete is None
        self.latest = row, {**flow, **state}
        return self.latest
