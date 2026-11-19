"""Monotonic timing shared by upstream observation and predeployment preparation."""
from contextvars import ContextVar
from functools import wraps
import time

_observation = ContextVar('verification_observation', default=None)


def checkpoint(milliseconds):
    spans = _observation.get()
    if spans is not None:
        spans['ack_checkpoint_ms'] += milliseconds


def observe(method, *, started=None, at=None, loader_ms=0.):
    @wraps(method)
    def call(self, arguments, ctx):
        began = time.perf_counter() if started is None else started
        wall = time.time() if at is None else at
        spans = {'ack_checkpoint_ms': 0.0}
        token = _observation.set(spans)
        try:
            result = method(self, arguments, ctx)
            if result.get('review_ref'):
                from harness_learning_v1.artifacts import write_once
                # Telemetry is separate from reproducible, authenticated review content.
                path = ctx.artifact_root/'observation-timing.json'
                if not path.exists():
                    write_once(path, {'review_ref': result['review_ref'], 'started_at_unix': wall,
                        'started_monotonic': began, 'finished_monotonic': time.perf_counter(),
                        'observation_ms': (time.perf_counter()-began)*1000,
                        'verifier_initialization_ms': loader_ms, **spans})
            return result
        finally:
            _observation.reset(token)
    return call
