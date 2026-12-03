"""Compile rule order/observation points, then execute one chronological packet stream."""
from dataclasses import replace
from copy import deepcopy
import math
from ..rules.model import Rule
from .actions import ListDecisionAction
from .models import bind_actions, definition

MODEL_VERSION = 'state-match-action-1'
DEFAULT_STAGES = ('lists', 'filter', 'rate', 'tcp', 'application')


def execution_rules(policy):
    rules = list(policy.actions)
    # Dynamic-list consumers declare a lookup stage; it is an explicit plan
    # action rather than a hidden runtime short-circuit.
    generated = {}
    explicit_lists = {rule.parameters.get('list_id', 'dynamic:' + rule.target)
                      for rule in rules if rule.action == 'address_list'}
    for rule in rules:
        params = rule.parameters
        if not params.get('blacklist', rule.action in {'http_slow_post_check', 'tls_session_anomaly_check'}):
            continue
        identity = params.get('list_id', 'dynamic:' + rule.target)
        if identity in explicit_lists: continue
        generated.setdefault(identity, Rule(rule.target, 'address_list', id='__list:' + identity,
            parameters={'list_id': identity, 'generated': True}, module=params.get('list_stage', 'lists'),
            priority=params.get('list_priority')))
    if policy.order_source == 'configured_priority_and_default_order':
        rules.extend(generated.values())
        stages = policy.stages or DEFAULT_STAGES
        unknown = {r.module or definition(r).module for r in rules} - set(stages)
        if unknown: raise ValueError('执行计划缺少模块阶段: ' + ', '.join(sorted(unknown)))
        direction = -1 if policy.priority_direction == 'descending' else 1
        rules.sort(key=lambda rule: (
            stages.index(rule.module or definition(rule).module),
            direction * rule.priority if rule.priority is not None else float('inf')))
    else:
        for rule in reversed(list(generated.values())):
            positions = [i for i, item in enumerate(rules)
                         if (item.module or definition(item).module) == rule.module]
            if rule.module == 'lists':
                position = 0
            elif positions:
                position = positions[0]
            else:
                raise ValueError('动态名单指定的阶段不存在: ' + rule.module)
            rules.insert(position, rule)
    return tuple(rules)


def replay(policy, rows, *, initial_state=None, window_start=None, include_trace=False):
    ordered = execution_rules(policy)
    store, actions = bind_actions(replace(policy, actions=ordered), initial_state, window_start)
    owners = {action.id: action for action in actions}
    timers = [action for action in actions if hasattr(action, 'advance')]
    for action in actions:
        if isinstance(action, ListDecisionAction): action.owners = owners
    saved = initial_state or {}
    origin = saved.get('__time_origin__')
    if origin is None and rows: origin = rows[0].get('ts_unix', rows[0]['ts']) - rows[0]['ts']
    dropped, dropped_by, packet_details, emitted = [], [], [], []
    same_events = list(saved.get('__events__', ())) == list(policy.events)
    event_base = saved.get('__event_base__', 0) if same_events else (
        rows[0]['ts_unix'] - origin - rows[0]['ts'] if rows and 'ts_unix' in rows[0] else 0)
    events = sorted(({**event, 'at': event['at'] + event_base} for event in policy.events), key=lambda event: event['at'])
    event_index = saved.get('__event_index__', 0) if same_events else 0
    previous = saved.get('__watermark__')

    def advance_time(stamp, absolute):
        store.begin({'ts': stamp, 'ts_unix': absolute})
        for action in timers:
            action.advance(stamp)
    for packet_index, packet in enumerate(rows):
        packet = dict(packet)
        if 'ts_unix' in packet: packet['ts'] = packet['ts_unix'] - origin
        stamp = packet['ts']
        if not isinstance(stamp, (int, float)) or not math.isfinite(stamp):
            raise ValueError('包时间戳必须是有限数值')
        if previous is not None and stamp < previous:
            raise ValueError('报文和状态事件必须按时间处理')
        previous = stamp
        while event_index < len(events) and events[event_index]['at'] <= stamp:
            event = events[event_index]
            advance_time(event['at'], origin + event['at'] if 'ts_unix' in packet else event['at'])
            action = owners[event['rule']]
            operation = event['operation']
            if operation in {'enable', 'disable'}:
                action.enabled = operation == 'enable'
            elif operation == 'parameters':
                action.reconfigure(event['parameters'], event['at'])
            elif operation == 'clear_list':
                action.states['list'].remove(owner=event.get('owner'))
            elif operation == 'add_list':
                values = {key: event[key] for key in ('ttl', 'decision', 'exempt') if key in event}
                action.states['list'].add(event['match'], event['at'], owner=event.get('owner'), **values)
            elif operation == 'remove_list':
                action.states['list'].remove(selector=event['match'])
            else:
                raise ValueError('不支持的配置事件: ' + operation)
            event_index += 1
        advance_time(stamp, packet.get('ts_unix', stamp))
        # Named observers run at their observation point even if an action later
        # drops the packet. Local observers only run when their action is reached.
        store.observe_at('ingress', packet)
        owner, exemptions = None, set()
        trace = {} if include_trace else None
        current_module = None
        for action in actions:
            if owner is not None:
                continue
            if action.module != current_module:
                if current_module is not None: store.observe_at('after:' + current_module, packet)
                current_module = action.module
                store.observe_at('before:' + current_module, packet)
            params = action.params
            if (not action.enabled or stamp < params.get('valid_from', -math.inf) or
                    stamp >= params.get('valid_until', math.inf) or
                    '*' in exemptions or action.id in exemptions or action.module in exemptions):
                continue
            store.observe_at('before:' + action.id, packet)
            decision = action.process(packet)
            if trace is not None:
                trace[action.id] = {'reason': decision.reason, 'dropped': decision.dropped}
            exemptions.update(decision.exempt)
            emitted.extend({'packet_index': packet_index, 'action_id': action.id, **event}
                           for event in decision.events)
            if decision.dropped:
                owner = decision.owner or action.id
                if owner not in owners or owners[owner].states.get('list') is not action.states.get('list'):
                    owner = action.id
                if isinstance(action, ListDecisionAction) and decision.owner:
                    owners[owner].blacklist_dropped += 1
                else:
                    owners[owner].direct_dropped += 1
        if current_module is not None and owner is None:
            store.observe_at('after:' + current_module, packet)
        if owner is None: store.observe_at('egress', packet)
        dropped.append(owner is not None)
        dropped_by.append(owner)
        if trace is not None: packet_details.append(trace)
    visible = {action.id: action.report(len(rows)) for action in actions if not action.id.startswith('__list:')}
    state_after = {'__states__': store.snapshot(), '__time_origin__': origin,
                   '__event_index__': event_index, '__watermark__': previous,
                   '__events__': deepcopy(list(policy.events)), '__event_base__': event_base,
                   '__actions__': {a.id: {'enabled': a.enabled, 'parameters': deepcopy(a.params),
                                         'configuration': deepcopy(a.rule.parameters),
                                         'trigger': deepcopy(a.trigger)} for a in actions}}
    gaps = sorted({gap for item in visible.values() for gap in item['evidence_gaps']})
    assumptions = ['未确认的模块顺序采用显式默认模型；不等同于设备执行顺序',
                   '挑战输出为模拟事件；固定PCAP不会自动产生客户端响应或重传',
                   '无维护状态时从零历史开始；静态名单和令牌初值按配置初始化',
                   '未绑定设备突发容量时令牌桶默认容纳一秒速率额度',
                   '仅统计报文通过/丢弃；分片重组检查不追溯修改之前报文的决定']
    if any(action.params.get('bandwidth_mode') == 'loose' for action in actions):
        assumptions.append('宽松限速采用单包跨额度透支模型；未确认1908固件的宽松模式及多CPU配额细节')
    if any(action.rule.action == 'tcp_ack_session_check' and action.params.get('mode') != 'strict' for action in actions):
        assumptions.append('ACK宽松检查按序列连续性学习；默认序列前向容差65535字节，可由sequence_window配置')
    if any(action.rule.action == 'native_http_behavior' for action in actions):
        assumptions.append('HTTP按重组后的请求头计数；多周期采用时间基准对齐的连续完整窗口')
        assumptions.append('其他方法按非GET/POST分类；多消息按一次重组输出含多个请求判定，未覆盖所有设备异常分类')
    if any(action.rule.variant == 'static' and action.rule.command == 'anti-ddos blacklist/bypass-item' for action in actions):
        assumptions.append('全局静态名单采用最长前缀优先，同前缀后配置优先；未确认为1908固件冲突规则')
    return {'dropped': dropped, 'dropped_by': dropped_by, 'actions': visible,
            'packet_details': packet_details, 'emitted_events': emitted, 'state_after': state_after,
            'evidence_gaps': gaps,
            'execution': {'model_version': MODEL_VERSION, 'mode': 'state_match_action',
                          'action_order': [r.id for r in ordered if not r.id.startswith('__list:')],
                          'plan_order': [r.id for r in ordered], 'order_source': policy.order_source,
                          'device_order_verified': policy.device_order_verified, 'states': store.describe(),
                          'input_packets': len(rows), 'model_dropped_packets': sum(dropped),
                          'model_forwarded_packets': len(rows) - sum(dropped),
                          'assumptions': assumptions}}
