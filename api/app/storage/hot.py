from psycopg.types.json import Jsonb

from . import chain

_INSERT = """
INSERT INTO events
(log_id,batch_id,event_ts,source_type,source_node,src_ip_pseudo,dst_ip_pseudo,
 subject_pseudo,actor_pseudo,action,status,event_type,content_masked,leaf_index,leaf_hash)
VALUES
(%(log_id)s,%(batch_id)s,%(timestamp)s,%(source_type)s,%(source_node)s,
 %(src_ip_pseudo)s,%(dst_ip_pseudo)s,%(subject_pseudo)s,%(actor_pseudo)s,
 %(action)s,%(status)s,%(event_type)s,%(content_masked)s,%(leaf_index)s,%(leaf_hash)s)
"""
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
    async with conn.cursor() as cursor:
        await cursor.executemany(_INSERT, [
            dict(row, batch_id=batch["batch_id"], leaf_index=i, leaf_hash=proof["leaves"][i])
            for i, row in enumerate(rows)
        ])
    # Reserve the unique batch and chain position before any WORM writes.
    await conn.execute(_LINK, await chain.link(conn, batch, proof))


async def record_copies(conn, batch_id, storage):
    await conn.execute("UPDATE custody SET storage=%s WHERE batch_id=%s",
                       (Jsonb(storage), batch_id))
