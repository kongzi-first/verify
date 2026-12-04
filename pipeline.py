"""Choose deterministic analysis or one statistical replay; return compact feedback."""
import time
from .effect.evaluation import _check_loaded
from .inputs.traffic import load_traffic
from .inputs.window import prepare_context
from .rules.native import parse_plan
from .rules.check import _range, is_static
from .feedback import result


def _verify(plan, context, timing_ms=None, *, export_state=False):
    timing = timing_ms if timing_ms is not None else {}
    method, phase = 'input', 'input'
    started = checkpoint = time.perf_counter()

    def finish_phase():
        nonlocal checkpoint
        now = time.perf_counter()
        timing[phase] = (now - checkpoint) * 1000
        checkpoint = now

    try:
        context, capture, markers = prepare_context(context)
        finish_phase()
        phase = 'parse'
        policy = parse_plan(plan)
        if policy.target != context['window']['victim_ip']:
            raise ValueError('策略目标与输入窗口的保护目标不同')
        finish_phase()
        method = 'deterministic' if is_static(policy) and not policy.events else 'statistical'
        if method == 'deterministic':
            phase = 'range'
            report = _range(policy, context)
            finish_phase()
        else:
            phase = 'read'
            traffic = load_traffic(context, capture=capture, markers=markers)
            finish_phase()
            phase = 'execute'
            report = _check_loaded(policy, context, traffic, timing, export_state=export_state)
    except Exception as exc:
        # Preserve the failed phase and the concrete error, not an empty
        # 'unknown' verdict or a stack trace in the caller's feedback.
        if phase not in timing: finish_phase()
        names = {'input': '输入整理', 'parse': '命令解析', 'read': '流量读取', 'execute': '动作执行', 'range': '范围计算'}
        report = result(method, summary='本次验证未完成。', issues=[{
            'phenomenon': f"{names.get(phase, phase)}未完成：{exc}"}])
    timing['total'] = (time.perf_counter() - started) * 1000
    report['timing_ms'] = {key: round(value, 3) for key, value in timing.items()}
    return report
