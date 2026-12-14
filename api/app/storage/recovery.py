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


async def process_node(app, node, limit=16):
    """Copy a bounded batch for one node without locking rows during network I/O."""
    async with app.state.db.connection() as conn:
        cur = await conn.execute(
            "SELECT batch_id::text, archive, manifest, object_hash, "
            "EXTRACT(EPOCH FROM (now() - created_at)) "
            "FROM replication_outbox WHERE NOT (completed ? %s) "
            "ORDER BY created_at, batch_id LIMIT %s", (node, limit),
        )
        rows = await cur.fetchall()
    selected_at = monotonic()
    for offset in range(0, len(rows), 4):
        group = rows[offset:offset + 4]
        results = await asyncio.gather(*(_copy_row(app, node, row) for row in group))
        if not any(results):
            return False
        async with app.state.db.connection() as conn:
            for (batch_id, _, _, _, age), result in zip(group, results, strict=True):
                if result is None:
                    continue
                async with conn.transaction():
                    await _complete_copy(conn, node, batch_id, result)
                metrics.synced(node, selected_at - max(0.0, float(age)))
    return len(rows) == limit


async def _copy_row(app, node, row):
    batch_id, body, manifest, digest, _ = row
    try:
        return await asyncio.to_thread(
            _ensure_node, app.state.minio[node], node, batch_id,
            bytes(body), bytes(manifest), digest,
        )
    except Exception as exc:
        _LOG.warning("replication failed for %s: %s", node, type(exc).__name__)
        return None


async def _complete_copy(conn, node, batch_id, result):
    # PostgreSQL serializes updates to each row and merges node results.
    update = Jsonb({node: result})
    cursor = await conn.execute(
        "UPDATE replication_outbox SET completed=completed || %s "
        "WHERE batch_id=%s RETURNING batch_id", (update, batch_id),
    )
    if await cursor.fetchone() is None:
        return
    await conn.execute(
        "UPDATE custody SET storage=storage || %s WHERE batch_id=%s", (update, batch_id),
    )
    await conn.execute(
        "DELETE FROM replication_outbox WHERE batch_id=%s "
        "AND completed ?& ARRAY['n1','n2','n3']", (batch_id,),
    )


async def _node_worker(app, node):
    while True:
        try:
            if await process_node(app, node):
                continue
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            _LOG.warning("replication worker failed for %s: %s", node, type(exc).__name__)
        await asyncio.sleep(0.2)


async def _metrics_worker(app):
    while True:
        try:
            await update_pending_metrics(app)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            _LOG.warning("replication metrics failed: %s", type(exc).__name__)
        await asyncio.sleep(0.5)


async def run(app):
    """Start independent node workers and rebuild durable backlog metrics."""
    await asyncio.gather(*(_node_worker(app, node) for node in _NODES), _metrics_worker(app))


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
