"""Swappable state for ingestion: PoW sliding window and replay store."""

import time
from collections import deque

WINDOW_S = 1.0
THRESHOLD_EVENTS = 20_000


class PowWindow:
    """Events seen in the last 1000 ms (sliding). Single process, asyncio: no lock needed."""

    def __init__(self, clock=time.monotonic) -> None:
        self._clock = clock
        self._entries: deque[tuple[float, int]] = deque()
        self._total = 0

    def _prune(self, now: float) -> None:
        while self._entries and self._entries[0][0] <= now - WINDOW_S:
            self._total -= self._entries.popleft()[1]

    def add(self, n_events: int) -> None:
        now = self._clock()
        self._prune(now)
        self._entries.append((now, n_events))
        self._total += n_events

    def count(self) -> int:
        self._prune(self._clock())
        return self._total

    def required_bits(self) -> int:
        return 8 if self.count() > THRESHOLD_EVENTS else 6


class ReplayStore:
    """batch_ids already accepted (or being stored right now).

    claim() is atomic for one asyncio process: it re-checks after its only await.
    The custody lookup (batch_id UNIQUE, filled by storage) keeps replays refused after a restart.
    # ponytail: unbounded in-memory set (~100 B per batch, ~10 MB/hour at 30 batches/s);
    # swap for a DB-only or TTL store if memory becomes a problem.
    """

    def __init__(self, db=None) -> None:
        self._db = db
        self._seen: set[str] = set()

    async def _in_custody(self, batch_id: str) -> bool:
        if self._db is None:
            return False
        async with self._db.connection() as conn:
            cur = await conn.execute("SELECT 1 FROM custody WHERE batch_id = %s", (batch_id,))
            return await cur.fetchone() is not None

    async def claim(self, batch_id: str) -> bool:
        """True if never seen: the id is now reserved. False = replay."""
        if batch_id in self._seen or await self._in_custody(batch_id) or batch_id in self._seen:
            return False
        self._seen.add(batch_id)
        return True

    def release(self, batch_id: str) -> None:
        """Undo a claim when storage failed, so the sender can retry."""
        self._seen.discard(batch_id)
