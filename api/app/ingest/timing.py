"""Per-stage timer. Off by default; flip ENABLED to measure. Logs durations only, never content."""

import logging
import time
from contextlib import contextmanager

ENABLED = False
_log = logging.getLogger("hk.timing")


class Timer:
    def __init__(self) -> None:
        self.stages: list[tuple[str, float]] = []

    @contextmanager
    def stage(self, name: str):
        if not ENABLED:
            yield
            return
        start = time.perf_counter()
        try:
            yield
        finally:
            self.stages.append((name, time.perf_counter() - start))

    def report(self) -> None:
        if ENABLED and self.stages:
            _log.info("ingest timings ms: %s", " ".join(f"{n}={s * 1000:.2f}" for n, s in self.stages))
