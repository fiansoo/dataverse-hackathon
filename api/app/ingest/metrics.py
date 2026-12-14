"""Part 2 metrics. The collectors are declared once in app.main.metrics (names fixed by SUJET.md);
this module only feeds them. Imported lazily to avoid a circular import with main.py."""

_wired = False


def _m():
    from app.main import metrics
    return metrics


def wire_pow_window(window) -> None:
    """hk_pow_difficulty / hk_pow_window_events computed at scrape time, so they fall back to 6 / 0
    even when traffic stops completely."""
    global _wired
    if not _wired:
        m = _m()
        m.pow_difficulty.set_function(window.required_bits)
        m.pow_window_events.set_function(window.count)
        _wired = True


def logs_received(n: int) -> None:
    _m().logs_received.inc(n)


def pow_result(ok: bool) -> None:
    _m().pow_validations.labels(result="accepted" if ok else "rejected").inc()


def rejected(cause: str) -> None:
    m = _m()
    m.batches.labels(result="rejected").inc()
    m.rejections.labels(cause=cause).inc()


def accepted(n_events: int, seconds: float) -> None:
    m = _m()
    m.batches.labels(result="accepted").inc()
    m.logs_accepted.inc(n_events)
    m.ingestion_seconds.observe(seconds)
