"""Small verification results and factual explanations; no packet logs or model calls."""


REASONS = {
    'outside_match': '未匹配配置的流量条件', 'no_match': '未匹配任何防御规则',
    'not_listed': '未命中名单', 'matched_drop': '命中过滤条件后丢弃',
    'within_rate': '令牌额度足够，放行', 'rate_exceeded': '令牌额度不足，丢弃',
    'below_filter_trigger': '过滤器尚未达到触发阈值', 'below_trigger': '尚未达到防御触发阈值',
    'below_syn_trigger': 'SYN流量尚未达到触发阈值', 'below_http_trigger': 'HTTP流量尚未达到触发阈值',
    'whitelist': '命中白名单豁免', 'address_list': '命中有效名单',
    'detect_only': '配置为只检测，不执行丢弃', 'disabled': '规则未启用或不在有效期内',
    'connection_limit': '新建连接未获准接入', 'connection_admitted': '新建连接获准接入',
    'connection_rate_exceeded': '新建连接速率额度不足', 'no_connection': '未形成可供本动作检查的TCP连接',
    'existing_flow': '沿用此前对该连接的接入决定', 'existing_admitted': '此前已准入的连接继续放行',
    'source_connection_rate': '每源窗口新建连接数超过阈值', 'connection_observed': '本次未触发每源连接封禁',
    'first_packet': '首包或重传未满足放行窗口，丢弃', 'retransmission_window': '重传满足配置窗口，放行',
    'synack_source_check': '检查SYNACK来源是否有本机发起连接记录',
    'authenticated_source': '来源仍在认证有效期内', 'challenge_required': '发出挑战并等待有效响应',
    'syn_source_challenge': '发出SYN源探测挑战并丢弃原包', 'awaiting_authentication': '尚未收到有效认证响应',
    'awaiting_fragment_reassembly': '分片尚未完成重组，本检查未丢弃',
    'uncreated_ACK': 'ACK未匹配有效的SYN握手会话', 'observed_session': '匹配有效的握手会话',
    'abnormal_source': '源行为计数达到处置阈值',
    'loose_session_rejected': '宽松ACK检查的失败或重传次数超过阈值',
    'loose_session_check': '宽松ACK检查尚未触发丢弃',
    'tls_session_anomaly': '按可见TLS握手和异常会话计数处置',
    'http_slow_post': '慢POST候选连接数达到处置阈值',
    'http_source_behavior': 'HTTP源行为已触发且仍在封禁期内',
    'http_request_observed': 'HTTP行为检查本次未触发丢弃',
    'list_updated': '按配置更新名单', 'check_passed': '本次检查未触发丢弃',
    'protocol_anomaly': '命中协议异常检查',
    'protocol_valid': '未命中配置的协议异常条件',
    'anomaly_rate_control': '异常流量经过配置的限速处置',
}


def explain(decision):
    """Render one representative decision from the values used by its executor."""
    text = REASONS.get(decision.reason, '本次检查丢弃' if decision.dropped else '本次检查放行')
    facts = decision.facts
    if 'tokens' in facts:
        unit = facts.get('cost_unit', '令牌')
        text += f"（按{facts['group_by']}计量，速率{facts['rate']:g}{facts['unit']}；代表包到达时剩余{facts['tokens']:g}{unit}，需{facts['cost']:g}{unit}）"
    elif 'count' in facts:
        text += f"（代表判定计数{facts['count']}，阈值{facts['threshold']}）"
    elif 'check' in facts:
        names = {'no_matching_observed_generation': '没有匹配的握手会话',
                 'observed_generation': '已观测到匹配会话', 'incomplete_TCP_header': 'TCP头信息不完整'}
        text += f"（检查项：{names.get(facts['check'], facts['check'])}）"
    elif 'failures' in facts:
        text += f"（代表判定失败{facts['failures']}/{facts['fail_limit']}次，重传{facts['repeats']}/{facts['repeat_limit']}次）"
    if facts.get('origin_reason'):
        text += '；代表封禁记录：' + facts['origin_reason']
    if facts.get('exempt'):
        text += '；豁免后续' + '、'.join(facts['exempt'])
    return text


def result(method, *, passed=False, summary='', attacks=None, business=None, issues=None):
    return {'passed': passed, 'method': method, 'summary': summary,
            'attacks': attacks or {}, 'business': business or {}, 'issues': issues or []}


def brief(report):
    """Readable view of the same compact result; no second report structure."""
    lines = [report['summary']]
    for name, item in report['attacks'].items():
        if item.get('covered') is True:
            lines.append(f'攻击{name}：范围已全部覆盖。')
        if 'samples' in item and item['rate'] is not None:
            target = f"，要求≥{item['minimum']:.1%}" if item.get('minimum') is not None else ''
            lines.append(f"攻击{name}：拦截{item['blocked']}/{item['samples']}包（{item['rate']:.1%}{target}）。")
    for name, item in report['business'].items():
        if item.get('overlap') is False:
            lines.append(f'业务{name}：未与丢弃范围相交。')
        if 'samples' in item and item['rate'] is not None:
            target = f"，要求≤{item['maximum']:.1%}" if item.get('maximum') is not None else ''
            lines.append(f"业务{name}：误丢{item['dropped']}/{item['samples']}包（{item['rate']:.1%}{target}）。")
    for issue in report['issues']:
        lines.append(issue['phenomenon'])
        if issue.get('reason'): lines.append('  ' + issue['reason'])
        for cause in issue.get('causes', []):
            lines.append(f"  {cause['packets']}包：{cause['reason']}")
        if issue.get('other_packets'):
            lines.append(f"  其余{issue['other_packets']}包属于其他处置路径。")
    timing = report.get('timing_ms', {})
    if timing:
        names = {'input': '输入', 'parse': '解析', 'read': '读取', 'execute': '执行', 'range': '范围计算', 'summary': '汇总'}
        phases = '、'.join(f'{names[key]}{value:g}' for key, value in timing.items() if key in names)
        lines.append(f"耗时{timing['total']:g}ms（{phases}）。")
    return '\n'.join(lines)
