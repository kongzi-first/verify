"""Render a Chinese overview from a completed prospective report; no live actions."""
from __future__ import annotations

import argparse
import html
import json
from pathlib import Path


LABELS = {
    'udp_known': 'UDP 已知攻击', 'udp_revision': 'UDP 攻击变化',
    'http': 'HTTP 攻击', 'ack': 'ACK 统计性防护',
}


def render(report_path):
    report_path = Path(report_path).resolve()
    data = json.loads(report_path.read_text())
    output = report_path.parent
    rows, times, samples, plotted = [], [], [], []
    fmt = lambda x: '缺失' if x is None else f'{100*x:.2f}%'
    millis = lambda x: '—' if x is None else f'{x:.2f}'
    seconds = lambda x: '—' if x is None else f'{x/1000:.3f}'
    for case in data['scenarios']:
        episodes = sorted(case.get('episodes', []), key=lambda e: e['pre_window'][0])
        if not episodes:
            rows.append([LABELS[case['scenario']], '未进入预验证', '—', '—', '—', '—', '—', case['status']])
            times.append([LABELS[case['scenario']], *['—']*8])
        for index, episode in enumerate(episodes, 1):
            name = LABELS[case['scenario']]
            if len(episodes) > 1:
                name += f' P{index}'
            prediction = episode.get('prediction') or {}
            windows = episode['post_windows']
            timing = episode['timing']
            rows.append([name, fmt(prediction.get('leakage_rate')),
                         *[fmt(w['actual']['leakage_rate']) for w in windows],
                         fmt(prediction.get('false_positive_rate')),
                         ' / '.join(fmt(w['actual']['false_positive_rate']) for w in windows),
                         episode['status']])
            times.append([name, millis(timing.get('preparation_ms')),
                          millis(timing.get('range_ms')), millis(timing.get('effect_ms')),
                          millis(timing.get('deterministic_prediction_ms')),
                          seconds(timing.get('verification_total_ms')),
                          seconds(timing.get('observation_to_verdict_ms')),
                          seconds(timing.get('native_apply_ms')),
                          f"{windows[0]['start']-episode['pre_window'][1]:.3f}" if windows else '—'])
            for window in windows:
                actual = window['actual']
                attack, business = actual['attack'], actual['business']
                samples.append([name, window['name'],
                                f"{window['end']-window['start']:.3f}", attack['samples'],
                                attack['arrived_lower'], business['samples'],
                                business['samples']-business['arrived_lower'],
                                window['status'], '; '.join(window['reasons'])])
            plotted.append((name, prediction, windows))
    def table(headings, values):
        cell = lambda value: html.escape(str(value))
        return '<table><tr>'+''.join('<th>'+cell(h)+'</th>' for h in headings)+'</tr>'+''.join(
            '<tr>'+''.join('<td>'+cell(v)+'</td>' for v in row)+'</tr>' for row in values)+'</table>'
    parts = ['<!doctype html><meta charset="utf-8"><title>四场景闭环实验分析</title>',
             '<style>body{font:16px system-ui;max-width:1400px;margin:32px auto;padding:16px;line-height:1.65}'
             'table{border-collapse:collapse;width:100%;font-size:14px;margin:20px 0}td,th{border:1px solid #ccc;'
             'padding:8px;text-align:right}td:first-child,th:first-child{text-align:left}img{max-width:100%}</style>',
             '<h1>四场景闭环实验：一次预测，对照三个后续窗口</h1>',
             '<p>真实发包 → Harness 读取当前窗口并提取特征 → 生成配置 → 当前 verify 预验证 → '
             '写入真实华为设备 → 固定收集三个后续窗口 → 两端原始抓包逐包核对 → 清理并核验设备。</p>',
             '<p>W₁ 预测在下发前冻结。W₂～W₄ 从配置确认时间的保守时钟上界开始连续划分，'
             '各自长度等于本次 W₁；不等待首次丢包，不事后挑选稳定区间。'
             '预测使用上游可疑标记和业务范围，实测使用独立打流记录和两端抓包。'
             '漏防率＝实际到达的攻击包／实际发出的攻击包；误伤率＝未到达的正常入向包／实际发出的正常入向包。'
             'HTTP 攻击以实际发起请求的首个 SYN 为计数单位。</p>',
             '<h2>预测与实测</h2>',
             table(['场景／配置', 'W₁ 预测漏防', 'W₂ 实测', 'W₃ 实测', 'W₄ 实测',
                    'W₁ 预测误伤', 'W₂／W₃／W₄ 实测误伤', '数据状态'], rows),
             '<p>这里比较的是旧窗口对未来窗口的预测，差异同时包含攻击变化、识别与处理延迟、模型偏差和设备行为。'
             '0% 表示本次样本中计数为零，不能推断所有流量始终零漏防、零误伤。</p>',
             '<p>ACK 三次真实运行均在预验证前遇到 30 秒观测有效期耗尽，没有 ACK 预测及对应后续窗口。'
             '第二次使用失败后刷新的工作流，第三次已实际执行绑定前刷新，但刷新观测、绑定和准入合计仍超过 30 秒。'
             '第三次还复现了请求未提交却持续等待回执的恢复缺陷。'
             '这些是当前闭环的真实失败，不能填成零漏防、零误伤，也不能用下发前无策略流量冒充下发后实测。'
             '完整 JSON 的 workflow_recheck 字段关联此前失败。</p>',
             '<img src="forecast-vs-actual.png" alt="各配置预测与后续窗口漏防率比较">',
             '<h2>耗时</h2>',
             table(['场景／配置', '准备 ms', '范围验证 ms', '效果验证 ms', '确定性数值诊断 ms',
                    '准备＋验证合计 s', '读取窗口至结论 s', '设备下发 s', 'W₁ 结束至 W₂ 开始 s'], times),
             '<p>范围验证用于确定性配置，效果验证用于统计性 ACK 配置；“—”表示该级跳过。'
             '确定性数值诊断只为本实验生成可比较的漏防／误伤预测，不改变线上范围验证的结论。'
             '准备包含初始化、输入转换以及统计性策略所需的上游窗口起点状态准备。'
             '合计还包含验证调用、数值诊断和记录开销；父阶段包含子阶段，不能重复相加。'
             '读取窗口至结论还包含上游观测、策略生成、编译和准入；设备下发另计。'
             '离线逐包审计和经验入库不计入在线验证延迟。</p>',
             '<h2>实际计数与有效性</h2>',
             table(['场景／配置', '窗口', '长度 s', '攻击发出', '攻击到达', '正常发出',
                    '正常未到达', '数据状态', '无效原因'], samples),
             '<p>四个场景分别新打对照流量和防护流量；ACK 包括三次实际中止。'
             'UDP 变化场景产生两份配置，成功测量部分共有四次防护激活、十二个后续验证窗口。'
             '完整 JSON 保留窗口时间、样本数、预测、时钟边界与原始证据引用。</p>',
             '<p>UDP 变化场景的旧学习资格审计要求每个攻击波次在动作后还剩至少 5010 个包；'
             '第二份配置下发较晚，未满足这个旧条件。本报告保留该失败，不授予旧资格；'
             '直接核验原始打流与完整抓包后，按预先约定的连续三个时间窗口独立计数。'
             '期间因共享源码变化而中止的两次对照尝试不参与结果统计，原始记录保留；'
             '后续运行使用只读代码快照，模型与 Harness 源码一致性有独立哈希证明。</p>',
             '<p><a href="report.json">完整 JSON</a> · <a href="summary.csv">逐窗口 CSV</a> · '
             '<a href="report.html">详细表</a> · <a href="forecast-vs-actual.pdf">图 PDF</a></p>']
    (output/'overview.html').write_text('\n'.join(parts))
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    from matplotlib.font_manager import FontProperties
    font = FontProperties(fname='/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc')
    fig, axes = plt.subplots(1, len(plotted), figsize=(16, 4.5), sharey=True, constrained_layout=True)
    for ax, (name, prediction, windows) in zip(axes, plotted):
        predicted = prediction.get('leakage_rate')
        if predicted is not None:
            ax.axhline(100*predicted, color='#d44e00', linestyle='--', label='W1 预测')
        values = [100*w['actual']['leakage_rate'] if w['actual']['leakage_rate'] is not None else float('nan') for w in windows]
        ax.plot(range(1, len(windows)+1), values, marker='o', color='#0969a2', label='后续实测')
        for i, value in enumerate(values, 1):
            ax.annotate(f'{value:.2f}%', (i, value), xytext=(0, 9), textcoords='offset points', ha='center', fontsize=9)
        ax.set_title(name, fontproperties=font, fontsize=12)
        ax.set_xticks(range(1, len(windows)+1), [w['name'] for w in windows])
        ax.set_ylim(-5, 113); ax.grid(alpha=.2)
    axes[0].set_ylabel('漏防率（%）', fontproperties=font)
    axes[-1].legend(prop=font, loc='center right')
    for extension in ('png', 'pdf'):
        fig.savefig(output/('forecast-vs-actual.'+extension), dpi=180)
    plt.close(fig)
    return output/'overview.html'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, required=True)
    print(render(parser.parse_args().report))
