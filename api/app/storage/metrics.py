"""Use the kit's existing collectors without duplicate registrations."""
from time import monotonic
from threading import Lock

_lag = {}
_pending_lock = Lock()
_in_flight = {node: 0 for node in ("n1", "n2", "n3")}
_backlog = {node: 0 for node in ("n1", "n2", "n3")}


def collectors():
    from ..main import metrics
    return metrics


def redactions(counts):
    for kind, count in counts.items():
        collectors().secret_redactions.labels(kind).inc(count)


def lag(node):
    return _lag.get(node, 0.0)


def synced(node, started):
    _lag[node] = monotonic() - started
    collectors().replication_lag.labels(node).set(_lag[node])


def change_in_flight(node, delta):
    with _pending_lock:
        _in_flight[node] += delta
        collectors().replication_pending.labels(node).set(_in_flight[node] + _backlog[node])


def set_backlog(node, count):
    with _pending_lock:
        _backlog[node] = count
        collectors().replication_pending.labels(node).set(_in_flight[node] + count)
