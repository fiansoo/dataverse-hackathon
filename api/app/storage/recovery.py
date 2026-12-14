"""Retry replication from the transactional outbox without storing plaintext logs."""
import asyncio
import hashlib
import logging
from io import BytesIO
from time import monotonic

from minio.error import S3Error
from psycopg.types.json import Jsonb

from . import metrics

_LOG = logging.getLogger("hk.storage.recovery")
_NODES = ("n1", "n3", "n2")


def _ensure_object(client, key, data, node=None):
    """Reuse an identical existing object; never overwrite a conflicting one."""
    try:
        response = client.get_object("logs", key)
    except S3Error as exc:
        if exc.code not in ("NoSuchKey", "NoSuchObject"):
            raise
    else:
        try:
            existing = response.read()
        finally:
            response.close()
            response.release_conn()
        if hashlib.sha256(existing).digest() != hashlib.sha256(data).digest():
            raise ValueError("Existing archive object differs")
        return client.stat_object("logs", key).version_id
    result = client.put_object("logs", key, BytesIO(data), len(data), content_type="application/json")
    if node is not None:
        metrics.collectors().replication_writes.labels(node, "ok").inc()
    return result.version_id


def _ensure_node(client, node, batch_id, body, manifest, digest):
    key = f"batches/{batch_id}.json"
    try:
        version_id = _ensure_object(client, key, body, node)
        if node != "n1":
            _ensure_object(client, f"manifests/{batch_id}.json", manifest, node)
    except Exception:
        metrics.collectors().replication_writes.labels(node, "failed").inc()
        raise
    return {"key": key, "version_id": version_id, "sha256": digest}


async def process_one(app):
    """Claim one row until its node results are saved; returns whether work existed."""
    async with app.state.db.connection() as conn, conn.transaction():
        cur = await conn.execute(
            "SELECT batch_id::text, archive, manifest, object_hash, completed "
            "FROM replication_outbox ORDER BY last_attempt_at NULLS FIRST, created_at "
            "FOR UPDATE SKIP LOCKED LIMIT 1"
        )
        row = await cur.fetchone()
        if row is None:
            return False
        batch_id, body, manifest, digest, completed = row
        body, manifest = bytes(body), bytes(manifest)
        started = monotonic()
        new_results = {}
        for node in _NODES:
            if node in completed:
                continue
            try:
                completed[node] = await asyncio.to_thread(
                    _ensure_node, app.state.minio[node], node, batch_id, body, manifest, digest
                )
                new_results[node] = completed[node]
                metrics.synced(node, started)
            except Exception as exc:
                # Never log data, object content, or credentials.
                _LOG.warning("replication failed for %s: %s", node, type(exc).__name__)
        if new_results:
            await conn.execute(
                "UPDATE custody SET storage=storage || %s WHERE batch_id=%s",
                (Jsonb(new_results), batch_id),
            )
        if all(node in completed for node in _NODES):
            await conn.execute("DELETE FROM replication_outbox WHERE batch_id=%s", (batch_id,))
        else:
            await conn.execute(
                "UPDATE replication_outbox SET completed=%s, last_attempt_at=now() WHERE batch_id=%s",
                (Jsonb(completed), batch_id),
            )
        return True


async def run(app):
    """Run until cancelled. The app owner must start this during app lifespan."""
    while True:
        try:
            worked = await process_one(app)
            await update_pending_metrics(app)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            _LOG.warning("replication worker failed: %s", type(exc).__name__)
            worked = False
        await asyncio.sleep(0.2 if worked else 2)


async def update_pending_metrics(app):
    """Rebuild queue gauges from durable state, including after API restart."""
    async with app.state.db.connection() as conn:
        cur = await conn.execute(
            "SELECT count(*) FILTER (WHERE NOT (completed ? 'n1')), "
            "count(*) FILTER (WHERE NOT (completed ? 'n2')), "
            "count(*) FILTER (WHERE NOT (completed ? 'n3')) FROM replication_outbox"
        )
        counts = await cur.fetchone()
    for node, count in zip(("n1", "n2", "n3"), counts, strict=True):
        metrics.set_backlog(node, count)
