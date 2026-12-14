"""Durable replication work. Payloads are already sanitized and encrypted."""
from pydantic_core import to_json

from .. import hklib


def pack(batch_id, archive, proof):
    """(body, manifest, digest) exactly as they will be written to the nodes."""
    body = to_json(archive)
    digest = hklib.sha256_hex(body)
    manifest = hklib.canonical_json(dict(proof, batch_id=batch_id, object_hash=digest))
    return body, manifest, digest


async def enqueue(conn, batch_id, body, manifest, digest):
    await conn.execute(
        "INSERT INTO replication_outbox (batch_id, archive, manifest, object_hash) "
        "VALUES (%s,%b,%b,%s)", (batch_id, body, manifest, digest),
    )
