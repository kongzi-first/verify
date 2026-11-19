"""Build verification context from explicit current-window A/B and suspect labels."""
from .cohorts import attacks, business


def _context_from_window(window, suspicious, A, B, thresholds=None):
    """A is the upstream attack cohorts; B is the trusted business cohorts.

    Neither is derived from the candidate plan. Only W supplies packet bytes.
    """
    if not isinstance(A, list) or not A or not isinstance(B, list):
        raise ValueError('A 必须是非空攻击范围列表，B 必须是业务范围列表')
    if not isinstance(suspicious, dict):
        raise ValueError('必须显式提供本轮可疑包记录偏移')
    limits = thresholds or {}
    context = {'window': window, 'attacks': [], 'business': []}
    for index, row in enumerate(A):
        if not isinstance(row, dict):
            raise ValueError('A 的每项必须是攻击范围对象')
        # Preserve upstream OR clauses and their field correlations verbatim.
        context['attacks'].append({**row, 'observation_index': row.get('observation_index', index),
                                  'min_reduction': row.get('min_reduction', limits.get('min_reduction'))})
    for row in B:
        if not isinstance(row, dict):
            raise ValueError('B 的每项必须是业务范围对象')
        context['business'].append({**row, 'max_loss': row.get('max_loss', limits.get('max_business_loss'))})
    cohorts = attacks(context)
    business(context)
    labels = [row['observation_index'] for row in cohorts]
    if any(type(label) is not int or label < 0 for label in labels) or len(set(labels)) != len(labels):
        raise ValueError('A 必须关联唯一的非负 observation_index')
    if not {str(label) for label in labels} <= suspicious.keys():
        raise ValueError('可疑标记缺少 A 对应的攻击标签')
    for key, offsets in suspicious.items():
        if (not isinstance(key, str) or not key.isdigit() or not isinstance(offsets, list)
                or any(type(offset) is not int or offset < 24 for offset in offsets)
                or len(set(offsets)) != len(offsets)):
            raise ValueError('可疑包记录偏移格式无效')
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
