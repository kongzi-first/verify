"""One chronological pass through an ordered chain; decisions are never revised."""
import math
from .actions import create_action

MODEL_VERSION = 'kt2-sequential-packet-1'


def replay(policy, rows, *, initial_state=None):
    if not policy.actions or len(policy.actions) != len(policy.action_ids):
        raise ValueError('动作链必须经过parse_plan解析，且每个动作有唯一ID')
    actions = [create_action(identity, action)
               for identity, action in zip(policy.action_ids, policy.actions)]
    for action in actions:
        if hasattr(action,'initialize'):
            action.initialize((initial_state or {}).get(action.policy.parameters['observer_id']))
    owners = {action.id: action for action in actions}
    blacklist = {}
    dropped, dropped_by, packet_details = [], [], []
    previous = None
    for packet in rows:
        stamp = packet['ts']
        if not isinstance(stamp, (int, float)) or not math.isfinite(stamp):
            raise ValueError('包时间戳必须是有限数值')
        if previous is not None and stamp < previous:
            raise ValueError('动作链输入必须按时间排序')
        previous = stamp
        for action in actions:
            action.advance(stamp)
        blocked = blacklist.get((packet.get('dstIP'), packet.get('srcIP')))
        if blocked is not None:
            owner = blocked['action_id']
            owners[owner].blacklist_dropped += 1
        else:
            owner = None
            for action in actions:
                if action.process(packet, blacklist):
                    owner = action.id
                    break
        dropped.append(owner is not None)
        dropped_by.append(owner)
        if any(hasattr(a,'decision') for a in actions):
            packet_details.append({a.id:dict(a.decision) for a in actions if getattr(a,'decision',None)})
    details = {action.id: action.report(len(rows)) for action in actions}
    gaps = sorted({gap for item in details.values() for gap in item['evidence_gaps']})
    return {'dropped': dropped, 'dropped_by': dropped_by, 'actions': details,
            'packet_details':packet_details,
            'state_after':{a.policy.parameters['observer_id']:a.snapshot() for a in actions if hasattr(a,'snapshot')},
            'evidence_gaps': gaps,
            'execution': {'model_version': MODEL_VERSION, 'mode': 'per_packet_sequential_short_circuit',
                          'action_order': list(policy.action_ids), 'order_source': policy.order_source,
                          'device_order_verified': False, 'input_packets': len(rows),
                          'model_dropped_packets': sum(dropped),
                          'model_forwarded_packets': len(rows) - sum(dropped),
                          'blacklist_scope': 'shared_destination_and_source',
                          'assumptions': [
                              '动作顺序是离线模型顺序，未证明为设备内部顺序',
                              '动作仅接收前序未丢弃的包；ACK继承同观察对象在W开始前的状态，其他动作从窗口起点清零',
                              '普通告警首次触发后保持激活；ACK模型单独维护确认与恢复状态，不假设连接空闲超时',
                              '正常TLS源豁免仅从实际观察到完整握手和应用数据时起生效，不追溯历史',
                              '固定PCAP重放，不生成丢包后的新响应、重传或挑战报文',
                              '动态黑名单跨本计划动作共享；条目在本窗口内不自动过期',
                              '限速采用单CPU及一秒令牌桶容量',
                          ]}}
