"""The 7 checks in SUJET.md order. Stops at the first failure."""

import inspect

from . import checks

CHECKS = [
    ("structure", checks.check_structure),
    ("pow", checks.check_pow),
    ("hash", checks.check_hash),
    ("key", checks.check_key),
    ("signature", checks.check_signature),
    ("freshness", checks.check_freshness),
    ("replay", checks.check_replay),
]


async def run(ctx: checks.Ctx):
    """None if accepted, else (cause, http_code) of the first failed check."""
    for name, check in CHECKS:
        with ctx.timer.stage(name):
            result = check(ctx)
            if inspect.isawaitable(result):
                result = await result
        if result is not None:
            return result
    return None
