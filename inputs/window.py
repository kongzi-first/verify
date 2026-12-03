"""Build verification context from explicit current-window A/B and suspect labels."""
import ipaddress
from .cohorts import attacks, business


def _context_from_window(window, suspicious, A, B, thresholds=None):
    """A is the upstream attack cohorts; B is the trusted business cohorts.

    Neither is derived from the candidate plan. Only W supplies packet bytes.
    """
    limits = thresholds or {}
    context = {'window': window, 'attacks': [], 'business': []}
    for index, row in enumerate(A):
        # Preserve upstream OR clauses and their field correlations verbatim.
        context['attacks'].append({**row, 'observation_index': row.get('observation_index', index),
                                  'min_reduction': row.get('min_reduction', limits.get('min_reduction'))})
    for row in B:
        context['business'].append({**row, 'max_loss': row.get('max_loss', limits.get('max_business_loss'))})
    if not isinstance(window, dict):
        raise ValueError('必须提供本轮窗口 W')
    detection = window.get('attack_detection') or {}
    evidence = detection.get('evidence') or {}
    existing = evidence.get('suspicious_packet_offsets')
    if existing is not None and existing != suspicious:
        raise ValueError('显式可疑标记与窗口已有标记不一致')
    # Internal packet loading still has one W record and one marker mapping.
    context['window'] = {**window, 'attack_detection': {**detection, 'evidence': {
        **evidence, 'suspicious_packet_offsets': suspicious}}}
    return context


def prepare_context(context):
    """Normalize W, A/B and labels once at the verification boundary."""
    if not isinstance(context, dict): raise ValueError('context 必须是字典')
    allowed = {'window', 'attack', 'attacks', 'business', 'scope_note', 'include_packet_trace'}
    if context.keys() - allowed:
        raise ValueError('不支持独立流量输入或额外 context 字段: ' + ', '.join(sorted(context.keys() - allowed)))
    attack_rows, business_rows = attacks(context), business(context)
    for row in [*attack_rows, *business_rows]:
        if {'pcap', 'raw_pcap', 'source_window', 'window'} & row.keys():
            raise ValueError('攻击和业务描述不能指定流量文件')
    attack_rows = [{**row, 'observation_index': row.get('observation_index', index)}
                   for index, row in enumerate(attack_rows)]
    labels = [row['observation_index'] for row in attack_rows]
    if any(type(label) is not int or label < 0 for label in labels) or len(set(labels)) != len(labels):
        raise ValueError('A 必须关联唯一的非负 observation_index')
    window = context.get('window')
    if not isinstance(window, dict) or window.get('schema_version') != 'online-window-v4':
        raise ValueError('必须提供上游 online-window-v4 窗口')
    ipaddress.ip_address(window['victim_ip'])
    evidence = window['attack_detection']['evidence']
    capture = evidence['source_capture']
    if not isinstance(capture.get('path'), str) or not capture['path']:
        raise ValueError('上游 source_capture 缺少 PCAP 路径')
    markers = evidence.get('suspicious_packet_offsets')
    if not isinstance(markers, dict) or not {str(label) for label in labels} <= markers.keys():
        raise ValueError('可疑标记缺少 A 对应的攻击标签')
    selected = {}
    for key, offsets in markers.items():
        if (not isinstance(key, str) or not key.isdigit() or not isinstance(offsets, list)
                or any(type(offset) is not int or offset < 24 for offset in offsets)
                or len(set(offsets)) != len(offsets)):
            raise ValueError('可疑包记录偏移格式无效')
        selected[int(key)] = set(offsets)
    prepared = {key: value for key, value in context.items() if key != 'attack'}
    prepared.update(attacks=attack_rows, business=business_rows)
    return prepared, capture, selected
