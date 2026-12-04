"""Useful compact feedback comes from actual decisions, not post-hoc guesses."""
import json
from unittest.mock import patch

import pytest

from verify.deployment import verify_plan, brief
from verify.effect.runtime import replay
from verify.rules.native import parse_plan
from verify.tests.test_sequential import ATTACK, LEGAL, TARGET, rate, chain, write_pcap
from verify.tests.test_static_filters import filters
from verify.tests.test_native_execution import http_plan, messages
from verify.tests.window_fixture import window_for


def verify_rows(tmp_path, plan, rows, *, A=None, B=None, **options):
    path = tmp_path / 'window.pcap'
    write_pcap(path, rows)
    W = window_for(path)
    for index, attack in enumerate(A or []):
        W['attack_detection']['evidence']['suspicious_packet_offsets'].setdefault(str(attack.get('observation_index', index)), [])
    return verify_plan(plan, window=W,
        suspicious=W['attack_detection']['evidence']['suspicious_packet_offsets'],
        A=A or [{'name': 'flood', 'min_reduction': .9}],
        B=B if B is not None else [{'name': 'web', 'match': {'srcIP': LEGAL}, 'max_loss': 0}], **options)


def icmp(stamp, source=ATTACK):
    return {'ts': stamp, 'srcIP': source, 'dstIP': TARGET, 'proto': 1}


def model(*rules):
    return {'schema_version': 'state-match-action-1', 'target': TARGET, 'rules': list(rules)}


def test_default_result_never_serializes_state_or_echoes_inputs(tmp_path):
    with patch('verify.effect.states.store.StateStore.snapshot', side_effect=AssertionError('no snapshot')):
        report = verify_rows(tmp_path, rate(), [icmp(0), icmp(.01), icmp(.02, LEGAL)])
    assert set(report) == {'passed', 'method', 'summary', 'attacks', 'business', 'issues', 'timing_ms'}
    assert report['attacks']['flood']['blocked'] == 1
    assert report['business']['web']['dropped'] == 1
    text = brief(report)
    assert '令牌额度不足' in text and '剩余' in text and 'action_1' in text
    assert set(tmp_path.iterdir()) == {tmp_path / 'window.pcap'}


def test_forward_path_counts_packet_once_across_two_accepting_rules(tmp_path):
    plan = model(
        {'id': 'first', 'action': 'rate_limit', 'match': {'proto': 1}, 'parameters': {'rate': 100}},
        {'id': 'second', 'action': 'rate_limit', 'match': {'proto': 1}, 'parameters': {'rate': 100}})
    report = verify_rows(tmp_path, plan, [icmp(0), icmp(.01), icmp(.02, LEGAL)])
    issue = next(issue for issue in report['issues'] if issue.get('group') == 'flood')
    assert sum(cause['packets'] for cause in issue['causes']) == 2
    assert 'first' in issue['causes'][0]['reason'] and 'second' in issue['causes'][0]['reason']
    assert '足够' in issue['causes'][0]['reason']


def test_upstream_drop_is_the_only_misdrop_owner(tmp_path):
    plan = model({'id': 'block', 'action': 'drop', 'match': {'srcIP': LEGAL}},
                 {'id': 'meter', 'action': 'rate_limit', 'match': {'proto': 1}, 'parameters': {'rate': 1}})
    report = verify_rows(tmp_path, plan, [icmp(0), icmp(.01, LEGAL)])
    issue = next(issue for issue in report['issues'] if issue.get('group') == 'web')
    assert issue['causes'][0]['packets'] == 1
    assert 'block' in issue['causes'][0]['reason'] and 'meter' not in issue['causes'][0]['reason']


def test_missing_cohort_preserves_other_measured_results(tmp_path):
    report = verify_rows(tmp_path, rate(), [icmp(0), icmp(.01)], B=[
        {'name': 'missing-http', 'match': {'srcIP': LEGAL}, 'max_loss': .01}])
    assert not report['passed']
    assert report['attacks']['flood']['rate'] == .5
    assert report['business']['missing-http']['rate'] is None
    assert '窗口内没有正常业务missing-http的样本' in brief(report)
    assert 'unknown' not in json.dumps(report)


def test_static_counterexample_names_actual_rule_and_business_only_once(tmp_path):
    plan = filters(('block', 'udp', ['source-ip ip 192.0.2.0 24'], 1))
    report = verify_rows(tmp_path, plan, [icmp(0)], A=[
        {'name': 'a', 'match': {'srcIP': '192.0.2.1', 'dstIP': TARGET, 'proto': 17}},
        {'name': 'b', 'match': {'srcIP': '192.0.2.2', 'dstIP': TARGET, 'proto': 17}}], B=[
        {'name': 'shared', 'match': {'srcIP': '192.0.2.95', 'dstIP': TARGET, 'proto': 17}}])
    assert report['method'] == 'deterministic' and not report['passed']
    assert len(report['issues']) == 1
    assert 'block' in report['issues'][0]['reason']
    assert '192.0.2.95' in brief(report)


def test_partial_static_coverage_is_a_proven_failure(tmp_path):
    plan = filters(('block', 'udp', ['source-ip ip 192.0.2.64 27'], 1))
    report = verify_rows(tmp_path, plan, [icmp(0)], A=[{
        'name': 'range', 'match': {'srcIP': '192.0.2.0/24', 'dstIP': TARGET, 'proto': 17}}], B=[
        {'name': 'safe', 'match': {'srcIP': '198.51.100.1', 'dstIP': TARGET}}])
    assert not report['passed'] and report['attacks']['range']['covered'] is False
    assert '反例未匹配任何丢弃规则' in brief(report)


def test_output_does_not_grow_with_packet_history(tmp_path):
    def run(count):
        return verify_rows(tmp_path, rate(), [icmp(i / 100000) for i in range(count)] + [icmp(1, LEGAL)])
    short, long = run(10), run(10000)
    assert len(json.dumps(long, ensure_ascii=False)) < len(json.dumps(short, ensure_ascii=False)) + 150
    assert long['attacks']['flood']['samples'] == 10000


def test_export_is_explicit_and_can_resume_a_window(tmp_path):
    report = verify_rows(tmp_path, rate(), [icmp(0), icmp(.01), icmp(.02, LEGAL)], export_state=True)
    assert report['state_after']['__states__']
    saved = json.loads(json.dumps(report['state_after']))
    observed = []
    replay(parse_plan(rate()), [icmp(.03)], initial_state=saved,
           on_packet=lambda row, owner, decisions: observed.append(owner))
    assert observed == ['action_1']


def test_dynamic_list_attributes_to_originating_rule_and_trigger(tmp_path):
    from verify.tests.test_native_state_lifecycle import native
    plan = native('dynamic-blacklist-mode auto', 'anti-ddos dynamic-blacklist action drop',
        'anti-ddos http-flood defend alert-request 1', 'anti-ddos http-flood high-freq-request request-num 1 interval 5')
    rows = messages(['GET', 'GET'])
    rows += [icmp(.4, source=ATTACK), icmp(.5, LEGAL)]
    report = verify_rows(tmp_path, plan, rows)
    # Actual ban rejects a later packet on another protocol; no invented rule.
    assert report['attacks']['flood']['blocked'] == 2
    observed = []
    replay(parse_plan(plan), rows, on_packet=lambda row, owner, decisions: observed.extend(
        (owner, decision.facts) for _, decision in decisions if decision.dropped and decision.reason == 'address_list'))
    assert observed[0][0] == 'action_1'
    assert 'HTTP高频请求' in observed[0][1]['origin_reason']


def test_shared_source_business_misdrop_names_blacklist_origin(tmp_path):
    from verify.tests.test_native_state_lifecycle import native
    from verify.tests.test_sequential import tcp
    plan = native('anti-ddos tcp-connection-flood alert-rate 1',
                  'anti-ddos tcp-connection-flood rate-check connection-num 2 interval 5')
    rows = [tcp(i / 10, flags=2, source=ATTACK, port=40000 + i) for i in range(3)]
    rows.append(icmp(.5, ATTACK))
    path = tmp_path / 'shared.pcap'
    write_pcap(path, rows)
    window = window_for(path, labels={'0': lambda ip: ip.p == 6})
    report = verify_plan(plan, window=window,
        suspicious=window['attack_detection']['evidence']['suspicious_packet_offsets'],
        A=[{'name': 'connections', 'min_reduction': .9}],
        B=[{'name': 'shared-user', 'match': {'srcIP': ATTACK, 'proto': 1}, 'max_loss': 0}])
    text = brief(report)
    assert report['business']['shared-user']['dropped'] == 1
    assert 'action_1' in text and '代表封禁记录' in text
    assert '5秒内新建3条连接' in text


def test_whitelist_is_reported_as_actual_bypass_not_as_a_rate_decision(tmp_path):
    plan = model({'id': 'white', 'action': 'exempt', 'match': {'srcIP': ATTACK},
                  'parameters': {'exempt': ['rate']}},
                 {'id': 'meter', 'action': 'rate_limit', 'match': {'proto': 1}, 'parameters': {'rate': 1}})
    report = verify_rows(tmp_path, plan, [icmp(0), icmp(.01), icmp(.1, LEGAL)])
    cause = next(issue for issue in report['issues'] if issue.get('group') == 'flood')['causes'][0]
    assert cause['packets'] == 2 and '白名单' in cause['reason']
    assert 'meter' not in cause['reason'] and '令牌' not in cause['reason']


def test_connection_rate_rejection_is_not_misattributed_to_concurrent_capacity():
    from verify.tests.test_sequential import tcp
    from verify.feedback import explain
    policy = parse_plan(model({'id': 'connections', 'action': 'connection_limit', 'match': {'proto': 6},
                               'parameters': {'rate': 1, 'max_connections': 100}}))
    decisions = []
    replay(policy, [tcp(0, flags=2), tcp(.1, flags=2, port=40001)],
           on_packet=lambda row, owner, path: decisions.extend(decision for _, decision in path if decision.dropped))
    assert decisions[0].reason == 'connection_rate_exceeded'
    assert '速率额度不足' in explain(decisions[0])
    assert decisions[0].facts['count'] == pytest.approx(.1)


def test_phase_timing_covers_success_and_early_failure(tmp_path):
    good = verify_rows(tmp_path, rate(), [icmp(0), icmp(.01, LEGAL)])
    bad = verify_rows(tmp_path, {'target': TARGET, 'zone_commands': ['not a command']}, [icmp(0)])
    for report in (good, bad):
        times = report['timing_ms']
        assert times['total'] >= 0
        assert sum(value for key, value in times.items() if key != 'total') <= times['total'] + .02
        assert '耗时' in brief(report)
    assert set(bad['timing_ms']) == {'input', 'parse', 'total'}
    assert '命令解析未完成' in brief(bad)


def test_experiment_prediction_does_not_pool_overlapping_cohorts():
    from verify.experiments.protocol import prediction
    report = {'passed': True, 'summary': 'ok', 'attacks': {'a': {'rate': .99}, 'b': {'rate': .9}},
              'business': {'one': {'rate': 0}}}
    assert prediction(report)['leakage_rate'] is None
    assert prediction(report)['attacks'] == report['attacks']
