"""Storage boundary for batches that passed all seven ingestion checks."""
from collections import Counter
from . import chain, clean, crypto, hot, metrics, outbox


async def store_batch(batch):
    from ..main import app
    state = app.state
    proof = chain.proofs(batch["logs"])
    rows = []
    counts = Counter()
    pseudonyms = {}
    for event in batch["logs"]:
        row, redactions = clean.clean_event(event, state.settings.hmac_key, pseudonyms)
        rows.append(row)
        counts.update(redactions)
    async with state.db.connection() as conn, conn.transaction():
        archive = await crypto.archive(conn, batch, rows, state.settings.master_key)
        await hot.write(conn, batch, rows, proof)
        # Durable work is committed with the event and custody rows. Object
        # storage is never contacted while the custody lock is held.
        await outbox.enqueue(conn, batch["batch_id"], archive, proof)
    metrics.redactions(counts)
