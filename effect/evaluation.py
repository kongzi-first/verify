"""Count outcomes by upstream cohort, retaining only aggregate explanations."""
import time
from ..inputs.cohorts import fraction
from ..rules.matching import matches
from ..feedback import result, explain
from .actions import Decision
from .runtime import replay
from .models import ModelUnavailable


class Outcomes:
    def __init__(self, context):
        self.attacks, self.business = context['attacks'], context['business']
        self.counts = {(kind, item['name']): [0, 0] for kind, items in (
            ('attack', self.attacks), ('business', self.business)) for item in items}
        self.causes = {key: {} for key in self.counts}

    def observe(self, packet, owner, decisions):
        # Labels are read AFTER execution and cannot affect defense decisions.
        groups = [('attack', item['name']) for item in self.attacks
                  if item['observation_index'] in packet.get('suspect_attacks', ())]
        if not packet.get('suspect', False):
            groups += [('business', item['name']) for item in self.business
                       if item.get('match') and matches(packet, item['match'])]
        if owner is not None:
            _, last = next(pair for pair in reversed(decisions) if pair[1].dropped)
            path = [(owner, last)]
        else:
            path = [(identity, decision) for identity, decision in decisions
                    if decision.reason not in {'outside_match', 'not_listed'} and not identity.startswith('__list:')]
            if not path: path = [('', Decision(reason='no_match'))]
        # A leaked packet belongs to ONE complete observed pass path.
        key = tuple((identity, decision.reason) for identity, decision in path)
        for group in groups:
            counts = self.counts[group]
            counts[0] += 1
            counts[1] += owner is not None
            if group[0] == 'attack' and owner is None or group[0] == 'business' and owner is not None:
                bucket = self.causes[group]
                if key not in bucket:
                    explanation = '；'.join(
                        (identity + '：' if identity else '') + explain(decision)
                        for identity, decision in path[:3])
                    if len(path) > 3: explanation += f'；另有{len(path) - 3}项检查未丢弃'
                    bucket[key] = {'packets': 0, 'reason': explanation}
                bucket[key]['packets'] += 1

    def report(self):
        attack_results, business_results, issues = {}, {}, []
        failed = incomplete = False
        for kind, items in (('attack', self.attacks), ('business', self.business)):
            for item in items:
                name = item['name']
                total, lost = self.counts[kind, name]
                rate = lost / total if total else None
                target = item.get('min_reduction' if kind == 'attack' else 'max_loss')
                valid_target = fraction(target)
                measured = {'samples': total, 'blocked' if kind == 'attack' else 'dropped': lost,
                            'rate': rate, 'minimum' if kind == 'attack' else 'maximum': target if valid_target else None}
                (attack_results if kind == 'attack' else business_results)[name] = measured
                if kind == 'business' and not item.get('match'):
                    incomplete = True
                    issues.append({'group': name, 'phenomenon': f'业务{name}未提供匹配范围，本项未验证。'})
                    continue
                if not total:
                    incomplete = True
                    issues.append({'group': name, 'phenomenon': f"窗口内没有{'攻击分量' if kind == 'attack' else '正常业务'}{name}的样本，本项未验证。"})
                    continue
                if not valid_target:
                    incomplete = True
                    issues.append({'group': name, 'phenomenon': f'{name}未提供有效的指标目标；已返回本窗口计算值。'})
                missed = valid_target and (rate < target if kind == 'attack' else rate > target)
                failed |= missed
                causes = sorted(self.causes[kind, name].values(), key=lambda entry: -entry['packets'])
                if causes:
                    affected = total - lost if kind == 'attack' else lost
                    issue = {'group': name, 'phenomenon': f"{name}{'漏过' if kind == 'attack' else '误丢'}{affected}/{total}包" +
                             ('，未达到配置要求。' if missed else '。'), 'causes': causes[:3]}
                    remaining = sum(cause['packets'] for cause in causes[3:])
                    if remaining: issue['other_packets'] = remaining
                    issues.append(issue)
        if not self.business:
            incomplete = True
            issues.append({'phenomenon': '未提供正常业务通道，本次未验证业务误伤。'})
        return attack_results, business_results, issues, failed, incomplete


def _check_loaded(policy, context, traffic, timing_ms=None, *, export_state=False):
    rows, _, _ = traffic
    outcomes = Outcomes(context)
    started = time.perf_counter()
    try:
        simulation = replay(policy, rows, initial_state=context['window'].get('observer_state'),
                            window_start=context['window'].get('time_range_Client_unix', [None])[0],
                            export_state=export_state, on_packet=outcomes.observe)
    except ModelUnavailable as exc:
        return result('statistical', summary='统计性验证未完成。', issues=[{'phenomenon': str(exc)}])
    finally:
        if timing_ms is not None: timing_ms['execute'] = (time.perf_counter() - started) * 1000
    started = time.perf_counter()
    attacks, business, issues, failed, incomplete = outcomes.report()
    for problem in simulation['issues']:
        incomplete = True
        descriptions = {
            'incomplete_TCP_header': '观察到的报文缺少完整TCP头，会话有效性检查未完成',
            'ambiguous_initial_SYN': '同一SYN匹配了多条活动连接记录，未能唯一绑定会话',
            'conflicting_SYNACK': '同一连接记录收到序列号相互冲突的SYNACK',
            'unmatched_or_ambiguous_SYNACK': '观察到的SYNACK没有唯一匹配的先前SYN记录',
            'ambiguous_generation': '同一报文匹配了多个连接代际，未能唯一绑定会话'}
        issues.append({'phenomenon': '本次模型限制：' + descriptions.get(problem, problem)})
    summary = ('统计性验证未通过。' if failed else '统计性验证未完成全部检查。' if incomplete else '统计性验证通过。')
    report = result('statistical', passed=not failed and not incomplete, summary=summary,
                    attacks=attacks, business=business, issues=issues)
    if export_state: report['state_after'] = simulation.get('state_after')
    if timing_ms is not None: timing_ms['summary'] = (time.perf_counter() - started) * 1000
    return report
