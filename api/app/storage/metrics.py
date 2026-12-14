"""Use the kit's existing collectors without duplicate registrations."""
from time import monotonic

_lag = {}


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
