from operator import itemgetter

from psycopg.types.json import Jsonb

from . import chain

_ROW = (
    "log_id", "timestamp", "source_type", "source_node", "src_ip_pseudo", "dst_ip_pseudo",
    "subject_pseudo", "actor_pseudo", "action", "status", "event_type", "content_masked",
)
_values = itemgetter(*_ROW)
COLUMNS = (*_ROW, "batch_id", "leaf_index", "leaf_hash")
# The table calls the event's own timestamp event_ts.
_COPY = f"COPY events ({','.join(COLUMNS).replace('timestamp', 'event_ts')}) FROM STDIN"
_LINK = """
INSERT INTO custody
(batch_id,source_module,key_fingerprint,created_at,event_count,payload_hash,
 merkle_root,previous_hash,current_hash,signature_valid,pow_nonce,pow_difficulty)
VALUES
(%(batch_id)s,%(source_module)s,%(key_fingerprint)s,%(created_at)s,%(event_count)s,
 %(payload_hash)s,%(merkle_root)s,%(previous_hash)s,%(current_hash)s,true,
 %(pow_nonce)s,%(pow_difficulty)s)
"""


async def write(conn, batch, rows, proof):
    # Nothing to escape: validated UUIDs, dates and enums, integers, hexadecimal and our own markers.
    lines = ["\t".join(map(str, _values(row))) + f"\t{batch['batch_id']}\t{i}\t{leaf}\n"
             for i, (row, leaf) in enumerate(zip(rows, proof["leaves"], strict=True))]
    async with conn.cursor() as cursor, cursor.copy(_COPY) as copy:
        await copy.write("".join(lines))
    # Reserve the unique batch and chain position before any WORM writes.
    await conn.execute(_LINK, await chain.link(conn, batch, proof))


async def record_copies(conn, batch_id, storage):
    await conn.execute("UPDATE custody SET storage=%s WHERE batch_id=%s",
                       (Jsonb(storage), batch_id))
