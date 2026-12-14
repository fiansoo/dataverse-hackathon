"""Child processes of the API: one computes the batches, low priority ones handle object storage.

In a single process all of this fights for the interpreter lock with the reception of batches.
The storage children only see encrypted archives.
"""
import asyncio
import os
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from multiprocessing import get_context

import urllib3
from minio import Minio

_clients = {}  # only filled in a child


class ChildError(Exception):
    """The work failed in the child; kind is the name of the original exception."""

    def __init__(self, kind):
        super().__init__(kind)
        self.kind = kind


def _start(hosts, user, password):
    os.nice(10)  # ingestion first
    # All children share one CPU: together they must not use up the container's quota, which would
    # freeze the API too until the next period.
    os.sched_setaffinity(0, {max(os.sched_getaffinity(0))})
    for node, host in hosts.items():
        _clients[node] = Minio(host, access_key=user, secret_key=password, secure=False,
                               http_client=urllib3.PoolManager(timeout=2, retries=False, maxsize=4))


def _call(function, node, args):
    try:
        return function(*((_clients[node],) if node else ()), *args), None
    except Exception as exc:  # noqa: BLE001 - not every exception can cross processes; its name can
        return None, type(exc).__name__


class Children:
    def __init__(self, count, initializer, *initargs):
        self._new = lambda: ProcessPoolExecutor(count, get_context("spawn"), initializer, initargs)
        self._pool = self._new()

    async def run(self, function, node, args):
        pool = self._pool
        try:
            result, error = await asyncio.get_running_loop().run_in_executor(pool, _call, function, node, args)
        except BrokenProcessPool:  # a child was killed: start again, the caller retries later
            if self._pool is pool:
                self._pool = self._new()
            raise
        if error:
            raise ChildError(error)
        return result

    def stop(self):
        self._pool.shutdown(wait=False, cancel_futures=True)


def start(hosts, settings):
    """One child per node for replication, so that a dead node only blocks its own; one for integrity."""
    credentials = _start, hosts, settings.minio_user, settings.minio_password
    return {"compute": Children(1, None), "replication": Children(len(hosts), *credentials),
            "integrity": Children(1, *credentials)}


async def run(app, pool, function, node, *args):
    """function(client of the node, *args) in a child, or in a thread when there are none (tests)."""
    children = getattr(app.state, "children", None)
    if not children:
        return await asyncio.to_thread(function, app.state.minio[node], *args)
    return await children[pool].run(function, node, args)


async def compute(app, function, *args):
    """function(*args) in the computing child. There is only one, so it can keep data between two calls."""
    children = getattr(app.state, "children", None)
    if not children:
        return function(*args)
    return await children["compute"].run(function, None, args)
