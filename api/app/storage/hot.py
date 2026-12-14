from contextlib import asynccontextmanager
from operator import itemgetter

from .. import hklib

_ROW = (
    "log_id", "timestamp", "source_type", "source_node", "src_ip_pseudo", "dst_ip_pseudo",
    "subject_pseudo", "actor_pseudo", "action", "status", "event_type", "content_masked",
)
_values = itemgetter(*_ROW)
COLUMNS = (*_ROW, "batch_id", "leaf_index", "leaf_hash")
# The table calls the event's own timestamp event_ts.
_COPY = f"COPY events ({','.join(COLUMNS).replace('timestamp', 'event_ts')}) FROM STDIN"
# Same formula as hklib.custody_hash, computed by PostgreSQL so that the custody lock
# is never held while waiting for the API (test_integrity checks both agree).
_LINK = """
INSERT INTO custody
(batch_id,source_module,key_fingerprint,created_at,event_count,payload_hash,
 merkle_root,previous_hash,current_hash,signature_valid,pow_nonce,pow_difficulty)
SELECT %(batch_id)s::uuid,%(source_module)s::text,%(key_fingerprint)s,%(created_at)s::text,%(event_count)s,
 %(payload_hash)s::text,%(merkle_root)s::text,head,
 encode(sha256(convert_to(concat_ws(':', head, %(batch_id)s::uuid, %(payload_hash)s::text,
  %(merkle_root)s::text, %(created_at)s::text, %(source_module)s::text,
  %(pow_nonce)s::bigint, %(pow_difficulty)s::int), 'UTF8')), 'hex'),
 true,%(pow_nonce)s::bigint,%(pow_difficulty)s::int
FROM (SELECT coalesce((SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1), %(genesis)s) AS head) AS chain
"""


@asynccontextmanager
async def writing(conn, batch, rows, proof):
    """Send the events, then wait for PostgreSQL at the end of the block."""
    # Nothing to escape: validated UUIDs, dates and enums, integers, hexadecimal and our own markers.
    lines = ["\t".join(map(str, _values(row))) + f"\t{batch['batch_id']}\t{i}\t{leaf}\n"
             for i, (row, leaf) in enumerate(zip(rows, proof["leaves"], strict=True))]
    async with conn.cursor() as cursor, cursor.copy(_COPY) as copy:
        await copy.write("".join(lines))
        yield


async def link(conn, batch, proof):
    # A separate statement, so that READ COMMITTED sees the previous link once the lock is ours.
    await conn.execute("SELECT pg_advisory_xact_lock(hashtext('custody'))")
    await conn.execute(_LINK, {
        "genesis": hklib.GENESIS_HASH,
        "merkle_root": proof["merkle_root"],
        "payload_hash": proof["payload_hash"],
        "key_fingerprint": hklib.key_fingerprint(batch["public_key"]),
        "event_count": len(batch["logs"]),
        **{k: batch[k] for k in ("batch_id", "created_at", "source_module", "pow_nonce", "pow_difficulty")},
    })
