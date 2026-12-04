"""Actions select no traffic themselves: match selects, execute queries/mutates state."""
from dataclasses import dataclass, field, replace
import re
from ..rules.matching import matches
from .states.store import group_key


@dataclass(frozen=True)
class Decision:
    dropped: bool = False
    owner: str | None = None
    exempt: tuple[str, ...] = ()
    events: tuple[dict, ...] = ()
    reason: str = ''
    facts: dict = field(default_factory=dict)


class Action:
    def __init__(self, rule, states, params, module):
        self.rule, self.id, self.states, self.params = rule, rule.id, states, params
        self.module = rule.module or module
        self.received = self.candidates = self.direct_dropped = self.blacklist_dropped = 0
        self.trigger = {'triggered': False, 'first_trigger_seconds': None}
        self.gaps = set()
        self.enabled = True

    def packet(self, original):
        if 'application' in self.states:
            return self.states['application'].latest[0] or original
        if 'flows' in self.states:
            return self.states['flows'].latest[0] or original
        if 'fragments' in self.states:
            return self.states['fragments'].latest or original
        return original

    def process(self, original):
        self.received += 1
        row = self.packet(original)
        if row.get('frag_offset', 0) > 0 and not row.get('reassembled_datagram') and isinstance(self.rule.match, dict):
            transport = {'srcPort', 'dstPort', 'tcp_syn', 'tcp_ack', 'tcp_flags'}
            if transport & self.rule.match.keys() and matches(
                    row, {key: value for key, value in self.rule.match.items() if key not in transport}):
                self.gaps.add('非首片端口或标志匹配依赖设备的分片关联语义')
        hit = matches(row, self.rule.match)
        self.candidates += hit
        if not hit: return Decision(reason='outside_match')
        if not self.enforcing:
            self.execute(row)
            return Decision(reason='detect_only')
        decision = self.execute(row)
        if not decision.reason: decision = replace(decision, reason='check_passed')
        if decision.reason.startswith('below_') and 'trigger' in self.states:
            trigger = self.states['trigger']
            readings = []
            if trigger.pps is not None:
                readings.append(f"当前{trigger.counter.count('all') / trigger.window:g}pps，阈值{trigger.pps:g}pps")
            if trigger.kbps is not None:
                readings.append(f"当前{trigger.counter.bytes.get('all', 0) * 8 / 1000 / trigger.window:g}Kbps，阈值{trigger.kbps:g}Kbps")
            facts = {'check': f"触发窗口{trigger.window:g}秒；" + '；'.join(readings)}
            decision = replace(decision, facts=facts)
        return decision

    @property
    def enforcing(self):
        return self.params.get('ddos_mode', 'detect-clean') == 'detect-clean'

    def execute(self, row):
        raise NotImplementedError

    def reconfigure(self, changes, stamp):
        structural = {'unit', 'cost_unit', 'group_by', 'prefix', 'state_scopes', 'services'}
        if changes.keys() & structural:
            raise ValueError('改变统计粒度或协议绑定需要重新绑定模型')
        bucket = self.states.get('bucket')
        if bucket:
            rate = changes.get('rate')
            unit = self.params.get('configured_unit', 'pps')
            if rate is not None:
                if unit in {'Kbps', 'kbps'}: rate *= 1000 / 8
                elif unit == 'bps': rate /= 8
            bucket.reconfigure(rate, changes.get('capacity'), stamp)
        trigger = self.states.get('trigger')
        if trigger:
            for field, attribute in (('alert_pps', 'pps'), ('alert_kbps', 'kbps'),
                                     ('recovery_seconds', 'recovery')):
                if field in changes: setattr(trigger, attribute, changes[field])
        if 'counter' in self.states and 'interval_seconds' in changes:
            self.states['counter'].seconds = changes['interval_seconds']
        if 'auth' in self.states:
            for field in ('timeout', 'validity'):
                if field in changes: setattr(self.states['auth'], field, changes[field])
        if 'idle_timeout' in changes:
            for kind in ('flows', 'connections'):
                if kind in self.states: self.states[kind].idle_timeout = changes['idle_timeout']
        self.params.update(changes)

    def block_source(self, source, stamp, *, reason=''):
        if not self.enforcing or not self.params.get('blacklist', True): return
        self.states['list'].add({'srcIP': source, 'dstIP': self.rule.target}, stamp,
                                ttl=self.params.get('blacklist_ttl'), owner=self.id, reason=reason)
        self.trigger.setdefault('blacklist_at_seconds', {}).setdefault(source, stamp)

    def diagnostics(self, total):
        trigger = self.states.get('trigger')
        if trigger:
            self.trigger.update(triggered=trigger.active, first_trigger_seconds=trigger.first_trigger,
                                peak_pps=trigger.counter.peak_packets / trigger.window,
                                peak_kbps=trigger.counter.peak_bytes * 8 / 1000 / trigger.window)
        return {'received_packets': self.received, 'candidate_packets': self.candidates,
                'model_dropped_packets': self.direct_dropped + self.blacklist_dropped,
                'direct_dropped_packets': self.direct_dropped,
                'shared_blacklist_dropped_packets': self.blacklist_dropped,
                'skipped_packets': total - self.received, 'trigger': self.trigger,
                'evidence_gaps': self.issues()}

    def issues(self):
        sessions = self.states.get('connections')
        if sessions: self.gaps.update(sessions.issues)
        return sorted(self.gaps)


class DropAction(Action):
    def execute(self, row):
        trigger = self.states.get('trigger')
        if trigger is not None and not trigger.active: return Decision(reason='below_filter_trigger')
        if self.params.get('blacklist'): self.block_source(row['srcIP'], row['ts'])
        selector = self.rule.match if isinstance(self.rule.match, dict) else {}
        fields = {'srcIP': '源地址', 'dstIP': '目的地址', 'proto': '协议', 'srcPort': '源端口', 'dstPort': '目的端口'}
        condition = '、'.join(f'{label}={selector[key]}' for key, label in fields.items()
                             if key in selector and isinstance(selector[key], (str, int)))
        return Decision(True, reason='matched_drop', facts={'check': condition} if condition else {})


class ExemptAction(Action):
    def execute(self, row):
        return Decision(exempt=tuple(self.params.get('exempt', ['*'])), reason='whitelist')


class ListDecisionAction(Action):
    def execute(self, row):
        def active(entry):
            owner = self.owners.get(entry.get('owner'))
            return (owner is None or (owner.enabled and owner.enforcing and
                    owner.params.get('valid_from', -float('inf')) <= row['ts'] <
                    owner.params.get('valid_until', float('inf'))))
        entry = self.states['list'].lookup(row, row['ts'],
            active=active if self.params.get('generated') else None)
        if not entry: return Decision(reason='not_listed')
        return Decision(entry.get('decision', 'drop') == 'drop', entry.get('owner'),
                        tuple(entry.get('exempt', ())), reason='address_list',
                        facts={'origin_reason': entry.get('reason', ''), 'exempt': entry.get('exempt', ())})


class ListUpdateAction(Action):
    def execute(self, row):
        fields = self.params.get('fields', ['srcIP', 'dstIP'])
        selector = {field: row[field] for field in fields}
        state = self.states['list']
        if self.params.get('operation', 'add') == 'remove':
            state.remove(selector=selector)
        else:
            state.add(selector, row['ts'], ttl=self.params.get('ttl'), owner=self.id,
                      decision=self.params.get('decision', 'drop'), exempt=self.params.get('exempt', []))
        return Decision(self.params.get('drop_current', False), reason='list_updated')


class RateControlAction(Action):
    def execute(self, row):
        cost = row.get('size', 0) if self.params['cost_unit'] == 'bytes' else 1
        accepted = self.states['bucket'].try_consume(group_key(row, self.params), row['ts'], cost,
            allow_debt=self.params.get('bandwidth_mode') == 'loose')
        unit = self.params.get('configured_unit', 'pps')
        rate = self.states['bucket'].rate
        if unit in {'Kbps', 'kbps'}: rate *= 8 / 1000
        elif unit == 'bps': rate *= 8
        return Decision(not accepted, reason='within_rate' if accepted else 'rate_exceeded', facts={
            **self.states['bucket'].latest, 'group_by': '、'.join(self.params.get('group_by', ['srcIP'])),
            'rate': rate, 'unit': unit, 'cost_unit': '字节' if self.params['cost_unit'] == 'bytes' else '令牌'})


class ConnectionControlAction(Action):
    def execute(self, row):
        flows = self.states['flows']
        annotated, flow = flows.latest
        if flow is None: return Decision(reason='no_connection')
        behavior = self.states['behavior']
        key = annotated['connection']
        admitted = behavior.sets['admitted']
        # Closed/expired sessions release capacity, including while no new SYN arrives.
        admitted.intersection_update(flows.live_keys)
        if key in admitted: return Decision(reason='existing_admitted')
        new = annotated.get('new_connection', False)
        if not new:
            previous = behavior.records['rejection_reasons'].get(key)
            if previous: return Decision(True, reason=previous['reason'], facts=previous['facts'])
            return Decision(key in behavior.sets['rejected'], reason='existing_flow')
        group = group_key(row, self.params)
        groups = behavior.records['groups']
        live = sum(groups.get(k) == group for k in admitted)
        rejected = self.params.get('max_connections') is not None and live >= self.params['max_connections']
        facts = {'count': live, 'threshold': self.params['max_connections']} if rejected else {}
        reason = 'connection_limit'
        if not rejected and 'bucket' in self.states:
            rejected = not self.states['bucket'].try_consume(group, row['ts'])
            if rejected:
                reason = 'connection_rate_exceeded'
                facts = {'count': self.states['bucket'].latest['tokens'], 'threshold': 1}
        behavior.sets['rejected' if rejected else 'admitted'].add(key)
        if not rejected: groups[key] = group
        else: behavior.records['rejection_reasons'][key] = {'reason': reason, 'facts': facts}
        return Decision(rejected, reason=reason if rejected else 'connection_admitted', facts=facts)


class ConnectionRateCheckAction(Action):
    """Count newly observed connections per source, then ban above the threshold."""
    def execute(self, row):
        if not row.get('new_connection'): return Decision()
        count = self.states['counter'].add(group_key(row, self.params), row['ts'])
        exceeded = count > self.params['connection_num'] and self.states['trigger'].active
        if exceeded:
            self.block_source(row['srcIP'], row['ts'], reason=f"每源{self.params['interval_seconds']}秒内新建{count}条连接，超过{self.params['connection_num']}条")
        return Decision(exceeded, reason='source_connection_rate' if exceeded else 'connection_observed',
                        facts={'count': count, 'threshold': self.params['connection_num']})


class FirstPacketAction(Action):
    def execute(self, row):
        flow = self.states['flows'].latest[1]
        if not self.states['trigger'].active: return Decision(reason='below_trigger')
        if flow is None: return Decision(reason='check_passed')
        history = self.states['first']
        key = row['connection']
        if key not in history.selected:
            history.remember(key, row)
            return Decision(True, reason='first_packet', facts={'check': f"要求同报文在{self.params['lower_ms']}至{self.params['upper_ms']}ms内重传；本次为首包"})
        seq, flags, start = history.selected[key]
        retransmission = (seq == row.get('tcp_seq') and flags == row.get('tcp_flags') and
                self.params['lower_ms'] / 1000 <= row['ts'] - start <= self.params['upper_ms'] / 1000)
        if not retransmission: history.remember(key, row)
        return Decision(not retransmission, reason='retransmission_window' if retransmission else 'first_packet',
                        facts={'check': f"距记录首包{(row['ts'] - start) * 1000:g}ms，要求{self.params['lower_ms']}至{self.params['upper_ms']}ms且序列/标志相同"})


class SynackAction(Action):
    def execute(self, row):
        flows = self.states['flows']
        self.trigger['observed_initiated_flows'] = len(flows.initiated)
        initiated = (row.get('srcIP'), row.get('srcPort'), row.get('dstPort')) in flows.initiated
        if not self.states['trigger'].active: return Decision(reason='below_trigger')
        return Decision(not initiated, reason='synack_source_check',
                        facts={'check': '有本机发起连接记录' if initiated else '没有本机发起连接记录'})


class SourceAuthAction(Action):
    def execute(self, row):
        state, key = self.states['auth'], group_key(row, self.params)
        if key in state.verified or state.accept(key, row):
            return Decision(reason='authenticated_source')
        if not self.enforcing: return Decision(reason='detect_only')
        if key not in state.pending:
            challenge = {**self.params['challenge'], 'source': row.get('srcIP'), 'at': row['ts']}
            state.challenge(key, row['ts'], self.params['response_match'], challenge)
            return Decision(True, events=(challenge,), reason='challenge_required')
        return Decision(True, reason='awaiting_authentication')


class NativeSourceAuthAction(Action):
    def execute(self, row):
        if not self.states['trigger'].active: return Decision(reason='below_syn_trigger')
        state = self.states['auth']
        if row['srcIP'] in state.verified: return Decision(reason='authenticated_source')
        if not self.enforcing: return Decision(reason='detect_only')
        key = state.connection_key(row)
        if key not in state.pending:
            event = state.start(row, self.params.get('mode', 'basic'))
            return Decision(True, events=(event,), reason='syn_source_challenge')
        return Decision(True, reason='awaiting_authentication')


class SessionCheckAction(Action):
    def execute(self, row):
        if row.get('frag') and not row.get('reassembled_datagram'):
            return Decision(reason='awaiting_fragment_reassembly')
        observed = self.states['connections'].latest
        clean = self.params.get('ddos_mode', 'detect-clean') == 'detect-clean'
        trigger = self.states.get('trigger')
        active = trigger.active if trigger else True
        invalid = not observed.get('established', False)
        if 'counter' in self.states and (invalid or self.params.get('behavior') == 'high_rate'):
            counter = self.states['counter']
            count = counter.add(group_key(row, self.params), row['ts'], row.get('size', 0))
            threshold = self.params.get('abnormal_count', self.params.get('max_packets', 1))
            if count >= threshold:
                if clean and active and self.params.get('blacklist', False):
                    self.block_source(row['srcIP'], row['ts'], reason=f"ACK异常源行为计数{count}，阈值{threshold}")
                invalid = True
            elif self.params.get('behavior') == 'high_rate':
                invalid = False
        reason = ('detect_only' if not clean else 'below_trigger' if not active else
                  'abnormal_source' if invalid and self.params.get('behavior') == 'high_rate' else
                  'uncreated_ACK' if invalid else 'observed_session')
        return Decision(clean and active and invalid, reason=reason,
                        facts={'check': observed.get('reason', '会话关联')})


class ACKSessionAction(SessionCheckAction):
    def execute(self, row):
        trigger = self.states.get('trigger')
        flags = self.states['behavior'].sets['flags']
        if trigger is not None and not trigger.active:
            flags.discard('strict_mode')
            return Decision(reason='below_trigger')
        stamp = row.get('ts_unix', row['ts'])
        behavior = self.states['behavior']
        source = row.get('srcIP')
        if stamp < behavior.records['verified_until'].get(source, -float('inf')):
            return Decision(reason='authenticated_source')
        mode = self.params.get('mode', 'loose')
        strict = (mode == 'strict' or mode == 'auto' and ('strict_mode' in flags or trigger is None or
                  trigger.above_since is not None and stamp - trigger.above_since >= self.params.get('start_delay', 3)))
        if strict:
            flags.add('strict_mode')
            return super().execute(row)
        observed = self.states['connections'].latest
        record = behavior.records[source]
        sessions = behavior.records['loose_sessions']
        key = tuple(row.get(field) for field in ('srcIP', 'srcPort', 'dstIP', 'dstPort'))
        previous = sessions.get(key)
        timeout = self.params.get('idle_timeout')
        if previous is not None and timeout is not None and stamp - previous['at'] >= timeout:
            previous = None
        seq, ack = row.get('tcp_seq', 0), row.get('tcp_ack_number', 0)
        payload = row.get('payload', b'')
        # Loose checking may learn an existing flow from its first ACK. This
        # never creates a SYN generation in the shared strict session observer.
        valid = observed.get('established') or previous is not None and (
            ((seq - previous['end']) & 0xffffffff) <= self.params.get('sequence_window', 65535) and
            ((ack - previous['ack']) & 0xffffffff) < 0x80000000 or
            seq == previous['seq'] and ack == previous['ack'] and payload == previous['payload'])
        signature = (seq, ack, payload)
        repeats = previous['repeats'] + 1 if previous and previous['signature'] == signature else 1
        if previous is None or valid:
            sessions[key] = {'seq': seq, 'end': (seq + len(payload)) & 0xffffffff, 'ack': ack,
                             'payload': payload, 'at': stamp, 'signature': signature, 'repeats': repeats}
        if valid:
            record['ok'] = record.get('ok', 0) + 1
            record['fail'] = 0
            if record['ok'] >= self.params.get('ok_times', 2):
                behavior.records['verified_until'][source] = stamp + self.params.get('validity', 1800)
        elif previous is not None:
            record['fail'] = record.get('fail', 0) + 1
            record['ok'] = 0
        invalid = record.get('fail', 0) > self.params.get('fail_times', 5)
        invalid |= repeats > self.params.get('retransfer_times', 100)
        return Decision(invalid, reason='loose_session_rejected' if invalid else 'loose_session_check', facts={
            'failures': record.get('fail', 0), 'fail_limit': self.params.get('fail_times', 5),
            'repeats': repeats, 'repeat_limit': self.params.get('retransfer_times', 100)})


class SessionAction(Action):
    """Common application enforcement; protocol facts and policy decisions stay separate."""
    def __init__(self, *args):
        super().__init__(*args)
        self.trigger.update(candidate_abnormal_sessions=0, peak_concurrent_connections=0)

    def connection(self, port):
        row, state = self.states['application'].latest
        if state is None or state['port'] != port: return row, None
        flows, behavior = self.states['flows'], self.states['behavior']
        live = flows.live(port)
        self.trigger['peak_concurrent_connections'] = max(self.trigger.get('peak_concurrent_connections', 0), live)
        if live >= self.params.get('concurrent_connections', 1):
            behavior.sets['flags'].add('destination_active')
            self.trigger.setdefault('destination_first_trigger_seconds', row['ts'])
        return row, state

    def assess(self, row, state):
        self.trigger['candidate_abnormal_sessions'] = self.trigger.get('candidate_abnormal_sessions', 0) + 1
        count = self.states['counter'].add(state['source'], row['ts'])
        if ('destination_active' in self.states['behavior'].sets['flags'] and
                count >= self.params.get('illegal_session_num', 1)):
            self.block_source(state['source'], row['ts'], reason=f"TLS异常会话计数{count}，阈值{self.params.get('illegal_session_num', 1)}")
            self.trigger.update(triggered=True)
            if self.trigger['first_trigger_seconds'] is None:
                self.trigger['first_trigger_seconds'] = row['ts']
            return True
        return False

    def issues(self):
        for state in self.states['application'].connections.values():
            if state.get('tls_capture_gap') or state.get('http_capture_gap'):
                self.gaps.add('本动作可见TCP流存在重组缺口或不支持的协议记录')
        return super().issues()


class TLSAction(SessionAction):
    def execute(self, row):
        row, state = self.connection(443)
        if state is None: return Decision()
        behavior = self.states['behavior']
        record = behavior.records[row['connection']]
        if state['tls_handshake_complete_at'] is not None and state['tls_application_data']:
            behavior.sets['normal_sources'].add(state['source'])
        incomplete = self.rule.variant == 'incomplete'
        anchor = state['tls_client_hello_at'] if incomplete else state['tls_handshake_complete_at']
        anchor_new = row.get('new_client_hello') if incomplete else row.get('new_handshake_complete')
        if anchor is None or anchor_new or not row.get('inbound') or not row.get('new_payload_ack'):
            return Decision()
        record['acks'] = record.get('acks', 0) + 1
        if record['acks'] < self.params.get('ack_packets', 10) or record.get('assessed'): return Decision()
        complete = state['tls_key_exchange_at'] if incomplete else state['tls_application_data_at']
        if state['tls_capture_gap']: return Decision()
        record['assessed'] = True
        if complete is not None or state['source'] in behavior.sets['normal_sources']: return Decision()
        if not (state['syn'] and state['syn_ack']):
            self.gaps.add('本动作可见ClientHello缺少双向SYN证据')
        return Decision(self.assess(row, state), reason='tls_session_anomaly')


class HTTPAction(SessionAction):
    def execute(self, row):
        row, state = self.connection(self.params.get('port', 80))
        if state is None: return Decision()
        behavior = self.states['behavior']
        record = behavior.records[row['connection']]
        if row.get('inbound') and row.get('payload') and not row.get('tcp_repeat'):
            record['small_packets'] = record.get('small_packets', 0) + (
                len(row['payload']) < self.params['payload_length_bytes'])
        prefix = state['http_prefix']
        if not record.get('candidate') and prefix.startswith(b'POST ') and b'\r\n\r\n' in prefix:
            length = re.search(rb'(?im)^content-length:\s*([0-9]+)\s*$', prefix.split(b'\r\n\r\n', 1)[0])
            if (length and int(length.group(1)) >= self.params['content_length_bytes'] and
                    record.get('small_packets', 0) >= self.params['packet_number'] and
                    not state.get('http_capture_gap')):
                record['candidate'] = True
                self.trigger['candidate_abnormal_sessions'] = self.trigger.get('candidate_abnormal_sessions', 0) + 1
        candidates = behavior.sets['candidates']
        if record.get('candidate') and state['closed_at'] is None: candidates.add(row['connection'])
        else: candidates.discard(row['connection'])
        if len(candidates) >= self.params['concurrent_connections']:
            for key in candidates:
                self.block_source(self.states['flows'].connections[key]['source'], row['ts'],
                                  reason=f"慢POST候选连接{len(candidates)}条，阈值{self.params['concurrent_connections']}条")
            self.trigger.update(triggered=True)
            if self.trigger['first_trigger_seconds'] is None: self.trigger['first_trigger_seconds'] = row['ts']
            return Decision(True, reason='http_slow_post')
        return Decision()


class HTTPBehaviorAction(Action):
    """Classify shared HTTP observations with independent per-policy statistics."""
    def exceeds(self, values):
        minimum = self.params.get('request_number', self.params.get('min_request_number', 0))
        if values['total'] <= minimum: return False
        if self.rule.variant == 'high_frequency': return True
        return (not values['unknown'] and values['matched'] * 100 >
                self.params.get('illegal_ratio_percent', 100) * values['total'])

    def advance(self, stamp):
        completed = self.states['statistics'].completed
        while completed:
            source, end, periods = completed.popleft()
            if self.states['trigger'].active and all(self.exceeds(values) for values in periods):
                self.mark_source(source, end, periods=periods)

    def mark_source(self, source, stamp, *, periods=None):
        if (not self.enabled or not self.enforcing or
                not self.params.get('valid_from', -float('inf')) <= stamp <
                    self.params.get('valid_until', float('inf'))):
            return
        blocked = self.states['behavior'].records['blocked_until']
        if stamp >= blocked.get(source, -float('inf')):
            blocked[source] = stamp + self.params.get('blacklist_ttl', 1200)
            values = (periods[0] if periods else self.states['statistics'].measure(
                source, stamp - self.states['statistics'].seconds + 1e-12, stamp + 1e-12))
            names = {'post_method': 'POST方法比例', 'other_method': '其他方法比例', 'high_frequency': '高频请求',
                     'large_resource': '大资源请求', 'multi_method': '多消息会话'}
            if self.rule.variant == 'multi_method':
                reason = f"HTTP多消息异常连接{self.states['counter'].count(source)}条，阈值{self.params['illegal_session_num']}条"
            else:
                reason = (f"HTTP{names[self.rule.variant]}：代表窗口请求{values['total']}次、匹配{values['matched']}次；"
                          f"计数阈值{self.params.get('request_number', self.params.get('min_request_number'))}")
            if periods: reason += f'，连续{len(periods)}个完整窗口满足条件'
            if 'illegal_ratio_percent' in self.params:
                reason += f"，比例阈值{self.params['illegal_ratio_percent']}%"
            self.states['behavior'].records['ban_reason'][source] = reason
            self.block_source(source, stamp, reason=reason)

    def execute(self, row):
        statistics = self.states['statistics']
        behavior = self.states['behavior']
        variant = self.rule.variant
        affected = set()
        for request in row.get('http_requests', []):
            affected.add(request['source'])
            identity = (request['connection'], request['id'])
            method = request['method']
            matched = method == 'POST' if variant == 'post_method' else method not in {'GET', 'POST'}
            known = True
            if variant == 'large_resource':
                known = request['resource_size'] is not None
                matched = known and request['resource_size'] > self.params['resource_size_kb'] * 1024
            statistics.add(request['source'], identity, request['at'], matched=matched, known=known)
        if variant == 'large_resource':
            for response in row.get('http_responses', []):
                if response['size'] is not None:
                    request = response['request']
                    affected.add(request['source'])
                    statistics.classify(request['source'], (request['connection'], request['id']),
                                        response['size'] > self.params['resource_size_kb'] * 1024)
        if variant == 'multi_method' and len(row.get('http_requests', [])) > 1:
            key = row['connection']
            if key not in behavior.sets['abnormal_sessions']:
                behavior.sets['abnormal_sessions'].add(key)
                request = row['http_requests'][0]
                self.states['counter'].add(request['source'], row['ts'])

        trigger = self.states['trigger'].active
        if variant == 'multi_method' and 'concurrent_connections' in self.params:
            trigger = self.states['flows'].live(80) > self.params['concurrent_connections']
        if not trigger: return Decision(reason='below_http_trigger')
        for source in affected:
            abnormal = (self.states['counter'].count(source) > self.params['illegal_session_num']
                        if variant == 'multi_method' else statistics.cycles == 1 and
                        statistics.ready(source, row['ts'], self.exceeds))
            if abnormal:
                self.mark_source(source, row['ts'])
        blocked = (row.get('dstIP') == self.rule.target and
                   row['ts'] < behavior.records['blocked_until'].get(row.get('srcIP'), -float('inf')))
        return Decision(blocked, reason='http_source_behavior' if blocked else 'http_request_observed',
                        facts={'origin_reason': behavior.records['ban_reason'].get(row.get('srcIP'), '')} if blocked else {})

    def issues(self):
        if self.rule.variant == 'large_resource' and any(not value['known'] for samples in
                self.states['statistics'].samples.values() for value in samples.values()):
            self.gaps.add('大资源检查存在缺少响应大小且没有已观测资源记录的请求')
        return super().issues()


class ProtocolCheckAction(Action):
    CHECKS = {'fragment_overlap', 'fragment_misaligned', 'dns_malformed', 'ip_malformed', 'udp_malformed',
              'tcp_flags', 'http_format', 'http_slow', 'tls_handshake_timeout', 'tls_format'}

    def execute(self, row):
        checks = self.params.get('checks', [])
        if isinstance(checks, str): checks = [checks]
        invalid = False
        for check in checks:
            if check in {'fragment_overlap', 'fragment_misaligned', 'dns_malformed', 'ip_malformed', 'udp_malformed'}:
                invalid |= bool(row.get(check))
            elif check == 'tcp_flags':
                flags = row.get('tcp_flags', 0)
                invalid |= bool((flags & 2 and flags & 1) or (flags & 2 and flags & 4) or flags == 0)
            elif check == 'http_format':
                state = self.states['application'].latest[1]
                if state and b'\r\n\r\n' in state['http_prefix']:
                    line = state['http_prefix'].split(b'\r\n', 1)[0]
                    invalid |= re.fullmatch(rb'[A-Z]+ [^\r\n ]+ HTTP/1\.[01]', line) is None
            elif check == 'http_slow':
                state = self.states['application'].latest[1]
                if state:
                    duration = row['ts'] - state['first_ts']
                    invalid |= (not state['http_request_complete'] and state['closed_at'] is None and
                                duration >= self.params['timeout'] and
                                state['client_payload_bytes'] / max(duration, 1e-9) < self.params['min_bytes_per_second'])
            elif check == 'tls_handshake_timeout':
                state = self.states['application'].latest[1]
                if state:
                    anchor = state['tls_client_hello_at']
                    invalid |= (anchor is not None and state['tls_handshake_complete_at'] is None and
                                row['ts'] - anchor >= self.params['timeout'] and not state['tls_capture_gap'])
            elif check == 'tls_format':
                state = self.states['application'].latest[1]
                invalid |= bool(state and state.get('tls_malformed'))
        trigger = self.states.get('trigger')
        if trigger is not None and not trigger.active:
            return Decision(reason='below_trigger')
        if invalid and self.params.get('blacklist'):
            self.block_source(row['srcIP'], row['ts'], reason='协议异常检查：' + '、'.join(checks))
        if invalid and 'bucket' in self.states:
            accepted = self.states['bucket'].try_consume(group_key(row, self.params), row['ts'])
            return Decision(not accepted, reason='anomaly_rate_control', facts={'check': '、'.join(checks)})
        trigger = self.states.get('trigger')
        return Decision(invalid and (trigger is None or trigger.active),
                        reason='protocol_anomaly' if invalid else 'protocol_valid', facts={'check': '、'.join(checks)})
