"""Storage boundary for batches that passed all seven ingestion checks."""
from collections import Counter
from time import monotonic

from minio.error import S3Error
from urllib3.exceptions import HTTPError

from . import chain, clean, crypto, hot, metrics, objects, outbox


async def store_batch(batch):
    from ..main import app
    started = monotonic()
    state = app.state
    proof = chain.proofs(batch["logs"])
    rows = []
    counts = Counter()
    for event in batch["logs"]:
        row, redactions = clean.clean_event(event, state.settings.hmac_key)
        rows.append(row)
        counts.update(redactions)
    async with state.db.connection() as conn, conn.transaction():
        archive = await crypto.archive(conn, batch, rows, state.settings.master_key)
        await hot.write(conn, batch, rows, proof)
        try:
            storage = await objects.replicate(batch["batch_id"], {
                "archive": archive, "proof": proof, "started": started
            })
        except (S3Error, HTTPError, OSError):
            # The encrypted archive and custody record commit together. A worker
            # resumes incomplete copies from this durable queue after an outage.
            await outbox.enqueue(conn, batch["batch_id"], archive, proof)
        else:
            await hot.record_copies(conn, batch["batch_id"], storage)
    metrics.redactions(counts)
