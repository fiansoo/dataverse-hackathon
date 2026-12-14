"""Storage boundary for batches that passed all seven ingestion checks."""
from asyncio import Semaphore, create_task

from .. import background, hklib
from . import crypto, hot, metrics, outbox, prepare, recovery

# PostgreSQL has one CPU: more batches at once only make each of them slower.
_writers = Semaphore(2)


async def store_batch(batch):
    from ..main import app
    state, batch_id, logs = app.state, batch["batch_id"], batch["logs"]
    # Ingestion keeps the canonical bytes it checked against payload_hash.
    canonical = getattr(logs, "canonical", None) or hklib.canonical_json(logs)
    async with _writers:
        text, proof, subjects, counts = await background.compute(
            app, prepare.events, batch_id, canonical, state.settings.hmac_key)
        async with state.db.connection() as conn:  # one transaction, rolled back on any error
            wrapped = await crypto.subject_keys(conn, state.settings.master_key, subjects)
            # Encrypted while PostgreSQL inserts the events.
            archive = create_task(background.compute(
                app, prepare.archive, batch_id, batch["public_key"], batch["signature"], wrapped,
                state.settings.master_key))
            try:
                await hot.write(conn, text)
            finally:
                packed = await archive
            recovery.keep(batch_id, *packed)
            # Durable work is committed with the event and custody rows. Object
            # storage is never contacted while the custody lock is held.
            # Sent in one go: PostgreSQL takes the lock, links and commits without waiting for us.
            async with conn.pipeline():
                await outbox.enqueue(conn, batch_id, *packed)
                await hot.link(conn, batch, proof)
                await conn.commit()
    metrics.redactions(counts)
