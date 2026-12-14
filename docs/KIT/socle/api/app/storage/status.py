"""Delegate the starter's GET /storage/status handler to storage_status()."""
import asyncio
from datetime import datetime, timezone

from . import metrics


def _inspect(client, node):
    count = size = 0
    for item in client.list_objects("logs", recursive=True):
        count += 1
        size += item.size
    mode = client.get_object_lock_config("logs").mode if node != "n1" else None
    return dict(healthy=True, object_count=count, size_bytes=size, object_lock_mode=mode)


async def _node(client, node):
    try:
        result = await asyncio.wait_for(asyncio.to_thread(_inspect, client, node), 2)
    except Exception:
        result = dict(healthy=False, object_count=0, size_bytes=0, object_lock_mode=None)
    metrics.collectors().storage_healthy.labels(node).set(int(result["healthy"]))
    return dict(result, replication_lag_seconds=metrics.lag(node))


async def storage_status():
    from ..main import app
    nodes = ("n1", "n2", "n3")
    results = await asyncio.gather(*(_node(app.state.minio[n], n) for n in nodes))
    return {"timestamp": datetime.now(timezone.utc).isoformat(), "nodes": dict(zip(nodes, results))}
