"""Explicitly request runtime diagnostics for mechanism/lifecycle regressions."""
from verify.effect.runtime import replay as execute


def replay(*args, **kwargs):
    return execute(*args, diagnostics=True, export_state=True, **kwargs)
