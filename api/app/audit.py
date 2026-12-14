"""Chained audit journal: current_hash = SHA256(previous_hash + row content).

The hash is computed by PostgreSQL on the stored values, with the same expression when a row is
written and when the chain is checked. Never put clear personal data in `reason` or `details`.
"""

from psycopg.types.json import Jsonb

_HASH = ("encode(sha256(convert_to(previous_hash || jsonb_build_array("
         "at AT TIME ZONE 'UTC', action, role, case_id, reason, result, details)::text, 'UTF8')), 'hex')")

_APPEND = f"""
INSERT INTO audit_log (at, action, role, case_id, reason, result, details, previous_hash, current_hash)
SELECT at, action, role, case_id, reason, result, details, previous_hash, {_HASH}
FROM (SELECT clock_timestamp() AS at, %s::text AS action, %s::text AS role, %s::text AS case_id,
             %s::text AS reason, %s::text AS result, %s::jsonb AS details,
             coalesce((SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1), repeat('0', 64)) AS previous_hash
     ) AS entry
RETURNING current_hash
"""

_BROKEN = f"""
SELECT count(*) FROM (
    SELECT previous_hash, current_hash, {_HASH} AS expected,
           lag(current_hash, 1, repeat('0', 64)) OVER (ORDER BY seq) AS parent
    FROM audit_log) AS chain
WHERE previous_hash <> parent OR current_hash <> expected
"""


async def lock(conn):
    # Separate statement, so the next one sees the row committed by the previous lock holder.
    await conn.execute("SELECT pg_advisory_xact_lock(hashtext('audit_log'))")


async def append(conn, action, result, *, role=None, case_id=None, reason=None, details=None):
    """Add a row and return its hash.

    Call inside a transaction, as its last statement: the chain head stays locked until commit.
    """
    from app.main import metrics
    await lock(conn)
    cur = await conn.execute(_APPEND, (action, role, case_id, reason, result, Jsonb(details or {})))
    current_hash, = await cur.fetchone()
    metrics.audit_entries.labels(action=action, result=result).inc()
    return current_hash


async def chain_valid(conn) -> bool:
    cur = await conn.execute(_BROKEN)
    return (await cur.fetchone())[0] == 0
