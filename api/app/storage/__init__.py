"""Storage boundary for batches that passed all seven ingestion checks."""
from asyncio import Semaphore

from . import chain, clean, crypto, hot, metrics, outbox, recovery


# PostgreSQL has one CPU: more batches at once only make each of them slower.
_writers = Semaphore(3)


async def store_batch(batch):
    from ..main import app
    state = app.state
    proof = chain.proofs(batch["logs"])
    rows, counts = clean.clean_batch(batch["logs"], state.settings.hmac_key)
    async with _writers, state.db.connection() as conn:  # one transaction, rolled back on any error
        keys = await crypto.open_keys(conn, rows, state.settings.master_key)
        async with hot.writing(conn, batch, rows, proof):
            # PostgreSQL is already inserting the events while we encrypt.
            packed = outbox.pack(batch["batch_id"], crypto.archive(batch, rows, keys), proof)
        recovery.keep(batch["batch_id"], *packed)
        # Durable work is committed with the event and custody rows. Object
        # storage is never contacted while the custody lock is held.
        # Sent in one go: PostgreSQL takes the lock, links and commits without waiting for us.
        async with conn.pipeline():
            await outbox.enqueue(conn, batch["batch_id"], *packed)
            await hot.link(conn, batch, proof)
            await conn.commit()
    metrics.redactions(counts)
