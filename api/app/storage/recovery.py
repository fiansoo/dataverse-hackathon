"""Retry replication from the transactional outbox without storing plaintext logs."""
import asyncio
import hashlib
import logging
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from io import BytesIO
from time import monotonic

from minio.error import S3Error
from psycopg.types.json import Jsonb

from .. import background
from . import metrics

_LOG = logging.getLogger("hk.storage.recovery")
_NODES = ("n1", "n3", "n2")
# Last batches, already encrypted: {batch_id: (body, manifest, digest, nodes not tried yet)}.
# Saves reading each archive back three times. Anything else comes from the outbox, so nothing depends on it.
_recent = {}
RECENT = 64  # about 20 MB


def keep(batch_id, body, manifest, digest):
    """Call just before the commit: workers only look up batches that are in the outbox."""
    _recent[batch_id] = body, manifest, digest, set(_NODES)
    if len(_recent) > RECENT:
        del _recent[next(iter(_recent))]


def _take(node, batch_id):
    """The copy to send if this process has it and never tried this node (so the object cannot exist)."""
    body, manifest, digest, untried = _recent.get(batch_id, (None, None, None, ()))
    if node not in untried:
        return None
    untried.remove(node)
    if not untried:
        del _recent[batch_id]
    return body, manifest, digest


def _ensure_object(client, key, data, check=True):
    """(version, written). Reuse an identical existing object; never overwrite a conflicting one."""
    if check:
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
            return client.stat_object("logs", key).version_id, False
    result = client.put_object("logs", key, BytesIO(data), len(data), content_type="application/json")
    return result.version_id, True


def _ensure_node(client, node, item):
    """(result for custody, objects written, None), or (None, 0, name of the error)."""
    batch_id, body, manifest, digest, check = item
    key = f"batches/{batch_id}.json"
    try:
        version_id, written = _ensure_object(client, key, body, check)
        if node != "n1":
            written += _ensure_object(client, f"manifests/{batch_id}.json", manifest, check)[1]
    except Exception as exc:  # noqa: BLE001 - the other batches of the group go on
        return None, 0, type(exc).__name__
    return {"key": key, "version_id": version_id, "sha256": digest}, int(written), None


def copy_group(client, node, items):
    """Runs in a child process: no metrics and no database here."""
    with ThreadPoolExecutor(len(items)) as threads:
        return list(threads.map(partial(_ensure_node, client, node), items))


async def process_node(app, node, limit=16):
    """Copy a bounded batch for one node without locking rows during network I/O."""
    async with app.state.db.connection() as conn:
        cur = await conn.execute(
            "SELECT batch_id::text, EXTRACT(EPOCH FROM (now() - created_at)) "
            "FROM replication_outbox WHERE NOT (completed ? %s) "
            "ORDER BY created_at, batch_id LIMIT %s", (node, limit),
        )
        rows = await cur.fetchall()
    selected_at = monotonic()
    writes = metrics.collectors().replication_writes
    for offset in range(0, len(rows), 4):
        group = rows[offset:offset + 4]
        items = []
        for batch_id, _ in group:
            copy = _take(node, batch_id)
            items.append((batch_id, *(copy or await _load(app, batch_id)), copy is None))
        done = {}
        for (batch_id, _), (result, written, error) in zip(
                group, await background.run(app, "replication", copy_group, node, node, items), strict=True):
            writes.labels(node, "ok").inc(written)
            if error:
                writes.labels(node, "failed").inc()
                _LOG.warning("replication failed for %s: %s", node, error)
            else:
                done[batch_id] = result
        if not done:
            return False
        async with app.state.db.connection() as conn:
            await _complete_copies(conn, node, done)
        for batch_id, age in group:
            if batch_id in done:
                metrics.synced(node, selected_at - max(0.0, float(age)))
    return len(rows) == limit


async def _load(app, batch_id):
    async with app.state.db.connection() as conn:
        cur = await conn.execute(
            "SELECT archive, manifest, object_hash FROM replication_outbox WHERE batch_id=%s", (batch_id,), binary=True,
        )
        return await cur.fetchone()


async def _complete_copies(conn, node, done):
    """Record {batch_id: result} for one node, and drop the batches that now have their three copies."""
    ids, update = list(done), Jsonb({batch_id: {node: result} for batch_id, result in done.items()})
    async with conn.pipeline():  # one round trip for the whole transaction
        # If a crash loses this, the copy is found identical and recorded again: no need to wait for the disk.
        await conn.execute("SET LOCAL synchronous_commit = off")
        # Same lock order as the other nodes and the integrity checker, so they can never deadlock.
        await conn.execute(
            "SELECT 1 FROM custody WHERE batch_id = ANY(%s::uuid[]) ORDER BY seq FOR NO KEY UPDATE", (ids,),
        )
        await conn.execute(
            "UPDATE custody SET storage = storage || result "
            "FROM jsonb_each(%s) AS done(id, result) WHERE batch_id = id::uuid", (update,),
        )
        await conn.execute(
            "UPDATE replication_outbox SET completed = completed || result "
            "FROM jsonb_each(%s) AS done(id, result) WHERE batch_id = id::uuid", (update,),
        )
        await conn.execute(
            "DELETE FROM replication_outbox WHERE batch_id = ANY(%s::uuid[]) "
            "AND completed ?& ARRAY['n1','n2','n3']", (ids,),
        )
        await conn.commit()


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
