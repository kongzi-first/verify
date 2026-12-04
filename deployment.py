"""The public verification entry: short results without input copies or packet logs."""
import time
from .pipeline import _verify
from .inputs.window import _context_from_window
from .feedback import brief, result


def verify_plan(plan, *, window, suspicious, A, B, thresholds=None, export_state=False):
    """Return conclusion, cohort metrics, factual attribution and phase timings.

    export_state explicitly requests maintained state for a later replay. The
    default call never serializes state, emits a report file or echoes inputs.
    """
    started = time.perf_counter()
    try:
        context = _context_from_window(window, suspicious, A, B, thresholds)
    except Exception as exc:
        elapsed = round((time.perf_counter() - started) * 1000, 3)
        report = result('input', summary='本次验证未完成。', issues=[{'phenomenon': f'输入整理未完成：{exc}'}])
        report['timing_ms'] = {'input': elapsed, 'total': elapsed}
        return report
    assembled = (time.perf_counter() - started) * 1000
    report = _verify(plan, context, export_state=export_state)
    report['timing_ms']['input'] = round(report['timing_ms'].get('input', 0) + assembled, 3)
    report['timing_ms']['total'] = round((time.perf_counter() - started) * 1000, 3)
    return report
