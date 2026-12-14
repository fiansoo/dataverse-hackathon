from .. import hklib


def proofs(logs):
    leaves = hklib.merkle_leaves(logs)
    return {
        "leaves": [leaf.hex() for leaf in leaves],
        "merkle_root": hklib.merkle_root(leaves),
        "payload_hash": hklib.payload_hash(logs),
    }


async def link(conn, batch, proof):
    # Acquire in a separate statement so READ COMMITTED sees the prior commit.
    await conn.execute("SELECT pg_advisory_xact_lock(hashtext('custody'))")
    cursor = await conn.execute("SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1")
    head = await cursor.fetchone()
    fields = {k: batch[k] for k in (
        "batch_id", "created_at", "source_module", "pow_nonce", "pow_difficulty"
    )}
    fields.update(previous_hash=head[0] if head else hklib.GENESIS_HASH,
                  merkle_root=proof["merkle_root"], payload_hash=proof["payload_hash"])
    return dict(fields, current_hash=hklib.custody_hash(**fields),
                key_fingerprint=hklib.key_fingerprint(batch["public_key"]),
                event_count=len(batch["logs"]))
