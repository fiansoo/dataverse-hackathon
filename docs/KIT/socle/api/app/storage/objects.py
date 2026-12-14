import asyncio
from io import BytesIO
from time import monotonic

from .. import hklib
from . import metrics


def _write(client, node, key, body):
    counter = metrics.collectors().replication_writes
    try:
        result = client.put_object("logs", key, BytesIO(body), len(body),
                                   content_type="application/json")
    except Exception:
        counter.labels(node, "failed").inc()
        raise
    counter.labels(node, "ok").inc()
    return result.version_id


def _copy(clients, started, key, body, manifest_key, manifest, digest):
    storage = {}
    for node in ("n1", "n2", "n3"):
        client = clients[node]
        version = _write(client, node, key, body)
        storage[node] = {"key": key, "version_id": version, "sha256": digest}
        if node != "n1":
            _write(client, node, manifest_key, manifest)
        metrics.synced(node, started)
    return storage


async def replicate(batch_id, obj):
    """Serialize the archive once. Only cold nodes receive the proof sidecar."""
    from ..main import app
    body = hklib.canonical_json(obj["archive"])
    digest = hklib.sha256_hex(body)
    manifest = hklib.canonical_json(dict(obj["proof"], batch_id=batch_id, object_hash=digest))
    pending = metrics.collectors().replication_pending
    nodes = ("n1", "n2", "n3")
    for node in nodes:
        pending.labels(node).inc()
    try:
        return await asyncio.to_thread(
            _copy, app.state.minio, obj["started"], f"batches/{batch_id}.json",
            body, f"manifests/{batch_id}.json", manifest, digest,
        )
    finally:
        for node in nodes:
            pending.labels(node).dec()
