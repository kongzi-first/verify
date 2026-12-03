"""Action definitions, declared state dependencies and configuration binding."""
from dataclasses import dataclass
from copy import deepcopy
from . import actions
from .states import (TokenBucketState, WindowCounterState, TriggerState, AddressListState,
                     FlowState, FirstPacketState, AuthenticationState, ApplicationState, FragmentState)
from .states.connections import BehaviorState, TCPAuthenticationState
from .states.tcp import ConnectionState
from .states.store import StateStore
from .states.counters import WindowStatisticState
from ..rules.matching import match_fields


@dataclass(frozen=True)
class Model:
    executor: type
    states: tuple[str, ...] = ()
    module: str = 'filter'


MODELS = {
    'drop': Model(actions.DropAction),
    'static_drop': Model(actions.DropAction),
    'exempt': Model(actions.ExemptAction, module='lists'),
    'address_list': Model(actions.ListDecisionAction, ('list',), 'lists'),
    'list_update': Model(actions.ListUpdateAction, ('list',), 'lists'),
    'rate_limit': Model(actions.RateControlAction, ('bucket',), 'rate'),
    'destination_rate_limit': Model(actions.RateControlAction, ('bucket',), 'rate'),
    'dns_source_query_rate_limit': Model(actions.RateControlAction, ('bucket',), 'application'),
    'dns_exact_domain_query_limit': Model(actions.RateControlAction, ('bucket',), 'application'),
    'connection_limit': Model(actions.ConnectionControlAction, ('flows', 'behavior'), 'tcp'),
    'native_connection_check': Model(actions.ConnectionRateCheckAction, ('flows', 'counter', 'trigger', 'list'), 'tcp'),
    'tcp_first_packet_discard': Model(actions.FirstPacketAction, ('flows', 'first', 'trigger'), 'tcp'),
    'synack_source_detect': Model(actions.SynackAction, ('flows', 'trigger'), 'tcp'),
    'source_auth': Model(actions.SourceAuthAction, ('auth',), 'tcp'),
    'native_syn_source_auth': Model(actions.NativeSourceAuthAction, ('auth', 'trigger'), 'tcp'),
    'tcp_session_check': Model(actions.SessionCheckAction, ('connections', 'counter'), 'tcp'),
    'tcp_ack_session_check': Model(actions.ACKSessionAction, ('connections', 'trigger', 'behavior'), 'tcp'),
    'fragment_check': Model(actions.ProtocolCheckAction, ('fragments',), 'filter'),
    'protocol_check': Model(actions.ProtocolCheckAction, (), 'filter'),
    'http_check': Model(actions.ProtocolCheckAction, ('flows', 'application'), 'application'),
    'native_http_behavior': Model(actions.HTTPBehaviorAction,
        ('flows', 'application', 'statistics', 'behavior', 'trigger', 'list'), 'application'),
    'dns_check': Model(actions.ProtocolCheckAction, ('flows', 'application'), 'application'),
    'http_slow_post_check': Model(actions.HTTPAction, ('flows', 'application', 'behavior', 'list'), 'application'),
    'tls_session_anomaly_check': Model(actions.TLSAction,
        ('flows', 'application', 'behavior', 'counter', 'list'), 'application'),
    'tls_check': Model(actions.ProtocolCheckAction, ('flows', 'application'), 'application'),
}


class ModelUnavailable(ValueError):
    def __init__(self, message, code='EFFECT_MODEL_UNAVAILABLE'):
        super().__init__(message)
        self.code = code


def definition(rule):
    if rule.action == 'tcp_syn_rate_defend':
        raise ModelUnavailable('SYN告警阈值不能等同于限速处置', 'NATIVE_SYN_RATE_EFFECT_UNMODELED')
    try:
        return MODELS[rule.action]
    except KeyError as exc:
        raise ModelUnavailable('尚未实现动作模型: ' + rule.action) from exc


def bind_actions(policy, initial_state=None, window_start=None):
    """Resolve dependencies once. Only an explicit common scope shares policy state."""
    checkpoints = initial_state or {}
    store, bound = StateStore(checkpoints.get('__states__')), []
    for rule in policy.actions:
        model = definition(rule)
        params = dict(rule.parameters)
        kinds = list(model.states)
        selector = rule.match
        if rule.action in {'drop', 'static_drop'} and params.get('alert_pps', 1) > 1:
            kinds.append('trigger')
        if (not (isinstance(selector, dict) and (selector.get('frag') == 0 or
                selector.get('fragment_position') == 0)) and
                {'srcPort', 'dstPort', 'tcp_flags', 'tcp_syn', 'tcp_ack', 'tcp_rst', 'tcp_fin'} & match_fields(selector)):
            kinds.append('fragments')
        if rule.action == 'connection_limit' and not {'rate', 'max_connections'} & params.keys():
            raise ValueError('连接保护需要rate或max_connections')
        if rule.action == 'native_http_behavior':
            params['alert_pps'] = params['alert_request_rps']
            if rule.variant == 'multi_method': kinds.append('counter')
        if rule.action == 'tcp_ack_session_check' and not {'alert_pps', 'alert_kbps'} & params.keys():
            kinds.remove('trigger')
        if rule.action in {'tcp_session_check', 'dns_check', 'protocol_check'} and params.get('alert_pps') is not None:
            kinds.append('trigger')
        if rule.action in {'dns_source_query_rate_limit', 'dns_exact_domain_query_limit'}:
            kinds = list(dict.fromkeys(['flows', 'application', *kinds]))
        group_by = params.get('group_by', [])
        if 'connection' in group_by and 'flows' not in kinds:
            kinds.insert(0, 'flows')
        if rule.action == 'connection_limit' and 'rate' in params:
            kinds.append('bucket')
        if rule.action in {'fragment_check', 'protocol_check'} and params.get('rate') is not None:
            kinds.append('bucket')
        if params.get('blacklist') and 'list' not in kinds:
            kinds.append('list')
        checks = params.get('checks', [])
        if isinstance(checks, str): checks = [checks]
        unsupported = set(checks) - actions.ProtocolCheckAction.CHECKS
        if unsupported: raise ModelUnavailable('尚未实现协议检查: ' + ', '.join(sorted(unsupported)))
        if any(check.startswith(('http_', 'tls_')) for check in checks):
            kinds = list(dict.fromkeys(['flows', 'application', *kinds]))
        if any(check.startswith('fragment_') for check in checks) and 'fragments' not in kinds:
            kinds.insert(0, 'fragments')
        if 'udp_malformed' in checks and 'fragments' not in kinds: kinds.insert(0, 'fragments')
        if {'flows', 'connections'} & set(kinds) and 'fragments' not in kinds:
            kinds.insert(0, 'fragments')
        dependency_order = ('fragments', 'flows', 'connections', 'application', 'first', 'auth',
                            'trigger', 'counter', 'statistics', 'bucket', 'behavior', 'list')
        kinds = sorted(set(kinds), key=dependency_order.index)
        at = rule.observe_at or 'before:' + rule.id
        scope = rule.state_scope or rule.id
        refs = {}
        checkpoint = None
        if rule.action == 'tcp_ack_session_check':
            observer = params.setdefault('observer_id', scope)
            checkpoint = checkpoints.get(observer)
            if checkpoint and (checkpoint.get('observer_id') != observer or checkpoint.get('target') != rule.target):
                raise ValueError('ACK初始状态的观察对象或资产不一致')
            if checkpoint and window_start is not None and checkpoint.get('watermark') > window_start:
                raise ValueError('ACK初始状态不能来自W起点之后')
            saved_action = checkpoints.get('__actions__', {}).get(rule.id, {})
            previous_params = saved_action.get('parameters', {}) if saved_action.get('configuration') == rule.parameters else {}
            params.setdefault('trigger_mode', previous_params.get('trigger_mode', 'fixed' if checkpoint else 'rolling'))
            params.setdefault('confirmations', previous_params.get('confirmations', 2 if checkpoint else 1))
            params.setdefault('recovery_seconds', 600)
            params['absolute_time'] = True
        for kind in kinds:
            config = {}
            selector, observing = None, False
            shared_observer = kind in {'flows', 'connections', 'application', 'fragments'}
            state_scope = params.get('state_scopes', {}).get(kind, scope if shared_observer else rule.id)
            state_at = at if shared_observer or kind == 'trigger' else 'persistent'
            if kind == 'trigger':
                state_at = params.get('trigger_observe_at', state_at)
                if state_at == 'local': state_at = 'before:' + rule.id
            if kind == 'flows':
                config = {'target': rule.target, 'idle_timeout': params.get('idle_timeout')}
                fragments = refs.get('fragments')
                factory = lambda config=config: FlowState(**config)
                config = {**config, 'fragment_scope': params.get('state_scopes', {}).get('fragments', scope) if fragments else None}
                observing = True
            elif kind == 'connections':
                config = {'target': rule.target, 'idle_timeout': params.get('idle_timeout')}
                saved = checkpoint.get('sessions') if checkpoint else params.get('initial_connections')
                factory = lambda saved=saved: ConnectionState(rule.target, saved, idle_timeout=params.get('idle_timeout'))
                observing = True
            elif kind == 'application':
                config = {'services': params.get('services'),
                          'flow_scope': params.get('state_scopes', {}).get('flows', scope)}
                factory = lambda flows=refs['flows'], services=params.get('services'): ApplicationState(flows, services)
                observing = True
            elif kind == 'bucket':
                unit = params.get('unit', rule.unit or 'pps')
                rate = params.get('rate', rule.limit)
                if rate is None: raise ValueError('限速动作缺少rate')
                rate = rate * 1000 / 8 if unit in {'Kbps', 'kbps'} else rate
                if unit == 'bps': rate /= 8
                capacity = params.get('capacity', max(1., rate))
                params.update(rate=rate, capacity=capacity, configured_unit=unit, cost_unit='bytes' if unit in
                              {'Kbps', 'kbps', 'bps', 'bytes_per_second'} else 'packets')
                if 'group_by' not in params:
                    params['group_by'] = ['srcIP'] if rule.action == 'dns_source_query_rate_limit' else ['dstIP']
                    if rule.action == 'dns_exact_domain_query_limit':
                        params['group_by'] = ['dstIP', 'dns_qname']
                config = {'rate': rate, 'capacity': capacity, 'group_by': params['group_by'],
                          'prefix': params.get('prefix')}
                factory = lambda rate=rate, capacity=capacity: TokenBucketState(rate, capacity)
            elif kind == 'trigger':
                config = {'pps': params.get('alert_pps'), 'kbps': params.get('alert_kbps'),
                          'window': params.get('window_seconds', 1),
                          'confirmations': params.get('confirmations', 1),
                          'recovery': params.get('recovery_seconds'),
                          'mode': params.get('trigger_mode', 'rolling')}
                factory = lambda config=config, saved=checkpoint: TriggerState(**config, state=saved)
                selector, observing = params.get('trigger_match', rule.match), True
                if rule.action == 'dns_check' and 'dns_malformed' in checks:
                    selector = {'all': [rule.match, {'dns_malformed': True}]}
                if rule.action == 'tcp_ack_session_check':
                    # FIN+ACK is outside this calibrated observer's ACK statistic.
                    selector = {'all': [rule.match, {'tcp_fin': 0}]}
                    config = {**config, 'absolute_time': True}
                elif rule.action == 'native_connection_check':
                    selector = {'all': [rule.match, {'new_connection': True}]}
                elif rule.action == 'native_http_behavior':
                    selector = {'dstIP': rule.target, 'http_new_requests': {'gt': 0}}
                    config = {**config, 'count_field': 'http_new_requests'}
            elif kind == 'counter':
                config = {'seconds': params.get('interval_seconds', params.get('window_seconds', 1))}
                factory = lambda config=config: WindowCounterState(**config)
            elif kind == 'statistics':
                config = {'seconds': params.get('interval_seconds', 5), 'cycles': params.get('cycle_number', 1)}
                factory = lambda config=config: WindowStatisticState(**config)
            elif kind == 'first':
                factory = FirstPacketState
            elif kind == 'behavior':
                # Threshold-dependent decisions must not contaminate shared protocol facts.
                state_scope = rule.id
                factory = BehaviorState
            elif kind == 'fragments':
                config = {'timeout': params.get('fragment_timeout', 2)}
                factory = lambda config=config: FragmentState(**config)
                observing = True
            elif kind == 'auth':
                if rule.action == 'native_syn_source_auth':
                    config = {'timeout': params.get('timeout', 3), 'validity': params.get('validity', 60),
                              'protocol': 'tcp'}
                    factory = lambda config=config: TCPAuthenticationState(config['timeout'], config['validity'])
                elif 'response_match' not in params or 'challenge' not in params:
                    raise ValueError('源认证需要明确的challenge和response_match')
                else:
                    config = {'timeout': params.get('timeout', 3), 'validity': params.get('validity', 60),
                              'group_by': params.get('group_by', ['srcIP']), 'prefix': params.get('prefix')}
                    factory = lambda config=config: AuthenticationState(**config)
                state_at, observing = at, True
            elif kind == 'list':
                state_scope = params.get('list_id', 'dynamic:' + rule.target)
                state_at = 'persistent'
                config = {'entries': params.get('entries', [])}
                factory = lambda config=config: AddressListState(**config)
            else:
                raise ValueError('模型声明了未知状态: ' + kind)
            refs[kind] = store.bind(kind, state_scope, state_at, config, factory,
                                   selector=selector, observing=observing,
                                   view=refs.get('application') or refs.get('flows') or refs.get('fragments'))
            if kind == 'list' and checkpoints.get('__actions__', {}).get(rule.id, {}).get('configuration') != rule.parameters:
                for entry in params.get('remove_entries', ()):
                    refs[kind].remove(selector=entry)
        bound.append(model.executor(rule, refs, params, model.module))
        if checkpoint and checkpoint.get('active') and 'behavior' in refs:
            refs['behavior'].sets['flags'].add('strict_mode')
        saved_action = checkpoints.get('__actions__', {}).get(rule.id)
        if saved_action and saved_action['configuration'] == rule.parameters:
            bound[-1].params.update(deepcopy(saved_action['parameters']))
            bound[-1].enabled = saved_action['enabled']
            bound[-1].trigger = deepcopy(saved_action['trigger'])
    return store, bound
