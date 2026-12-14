"""Durable replication work. Payloads are already sanitized and encrypted."""
from .. import hklib


async def enqueue(conn, batch_id, archive, proof):
    body = hklib.canonical_json(archive)
    digest = hklib.sha256_hex(body)
    manifest = hklib.canonical_json(dict(proof, batch_id=batch_id, object_hash=digest))
    await conn.execute(
        "INSERT INTO replication_outbox (batch_id, archive, manifest, object_hash) "
        "VALUES (%s,%s,%s,%s)", (batch_id, body, manifest, digest),
    )
