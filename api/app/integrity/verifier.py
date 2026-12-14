"""Re-reads N1 objects, compares them with the hash kept in `custody`, repairs them from N2.

Nothing stored on N1 is trusted: the expected hash comes from the database only.
"""

import asyncio
import logging
import time
from datetime import datetime, timezone
from io import BytesIO

from minio.error import S3Error

from app import audit, background, hklib

BUCKET = "logs"
MAX_INTERVAL_S = 10   # SUJET.md part 4: "10 au plus"
BUDGET_S = 5.0        # reading time per pass, so that a pass always ends before the next one
PAUSE = 5             # rest 5 times longer than each read: bursts would freeze ingestion (container CPU quota)
RECENT = 100          # newest objects, always re-read in full
# ponytail: only the newest 10,000 batches are watched; split the scan in pages if more are needed.
WINDOW = 10_000
MISSING = {"NoSuchKey", "NoSuchVersion", "MethodNotAllowed"}  # the last one = delete marker

_log = logging.getLogger("hk.integrity")

_ROWS = f"""
SELECT seq, batch_id::text, coalesce(storage#>>'{{n1,key}}', 'batches/' || batch_id || '.json'),
       coalesce(storage#>>'{{n1,sha256}}', storage#>>'{{n2,sha256}}', storage#>>'{{n3,sha256}}'),
       storage#>>'{{n1,version_id}}', storage#>>'{{n2,version_id}}', storage#>>'{{n3,version_id}}',
       integrity_status, last_verified_at
FROM custody WHERE storage ? 'n1' ORDER BY seq DESC LIMIT {WINDOW}
"""

# Same formula as hklib.custody_hash, run by PostgreSQL to keep the API responsive.
_CUSTODY_BROKEN = """
SELECT count(*) FROM (
    SELECT previous_hash, current_hash,
           encode(sha256(convert_to(concat_ws(':', previous_hash, batch_id, payload_hash, merkle_root,
                  created_at, source_module, pow_nonce, pow_difficulty), 'UTF8')), 'hex') AS expected,
           lag(current_hash, 1, repeat('0', 64)) OVER (ORDER BY seq) AS parent
    FROM custody) AS chain
WHERE previous_hash <> parent OR current_hash <> expected
"""


class Unreachable(Exception):
    """The node does not answer: nothing can be concluded about its objects."""


class Row:
    def __init__(self, values):
        (self.seq, self.batch_id, self.key, self.expected, self.n1, self.n2, self.n3,
         self.status, self.verified_at) = values


def fetch(client, key, version_id=None):
    """(bytes, sha256), or (None, None) if the node is up but the object is missing or unreadable."""
    for attempt in range(2):
        response = None
        try:
            response = client.get_object(BUCKET, key, version_id=version_id)
            data = response.read()
            return data, hklib.sha256_hex(data)
        except S3Error as exc:
            if exc.code in MISSING:
                return None, None
        except Exception:  # noqa: BLE001 - cut connection or damaged object: decided below
            pass
        finally:
            if response is not None:
                response.close()
                response.release_conn()
        if attempt == 0:
            time.sleep(0.5)
    try:
        if client.bucket_exists(BUCKET):
            return None, None
    except Exception:  # noqa: BLE001
        pass
    raise Unreachable


def latest_versions(client):
    """{key: version_id} of the current N1 objects. Deleted objects are absent."""
    try:
        return {item.object_name: item.version_id
                for item in client.list_objects(BUCKET, prefix="batches/", recursive=True, include_version=True)
                if str(item.is_latest).lower() == "true" and not item.is_delete_marker}
    except Exception as exc:
        raise Unreachable from exc


def digests(client, keys, budget=None):
    """SHA-256 of the objects (None if missing), in order, stopping once the time budget is spent."""
    found, deadline = [], None if budget is None else time.monotonic() + budget
    for key in keys:
        started = time.monotonic()
        if deadline is not None and started > deadline:
            break
        found.append(fetch(client, key)[1])
        if deadline is not None:
            time.sleep(PAUSE * (time.monotonic() - started))
    return found


def plan(rows, latest):
    """(suspects, others). Suspects are always read; others are read while the time budget lasts."""
    suspects, others = [], []
    for row in rows:
        replaced = row.key not in latest or (row.n1 is not None and latest[row.key] != row.n1)
        (suspects if replaced or row.status == "corrupt" else others).append(row)
    oldest_check_first = sorted(others[RECENT:], key=lambda r: (r.verified_at is not None, r.verified_at or 0))
    return suspects, others[:RECENT] + oldest_check_first


class Verifier:
    def __init__(self, app):
        self.app = app
        self._lock = asyncio.Lock()
        self.last = {"verified_at": None, "objects_verified": 0, "duration_seconds": None, "n1_reachable": None}
        self.chains = {"custody": None, "audit": None}

    async def run_forever(self):
        interval = max(1, min(self.app.state.settings.integrity_interval_s, MAX_INTERVAL_S))
        while True:
            started = time.monotonic()
            try:
                await self.run_once()
            except Exception as exc:  # noqa: BLE001 - a dependency may be restarting; try again next pass
                _log.warning("integrity pass failed: %s", type(exc).__name__)
            await asyncio.sleep(max(0.5, interval - (time.monotonic() - started)))

    async def run_once(self):
        async with self._lock:
            started = time.monotonic()
            await self._check_chains()
            try:
                verified = await self._check_objects()
            except (Unreachable, background.ChildError):
                self.last["n1_reachable"] = False
                raise
            duration = time.monotonic() - started
            now = datetime.now(timezone.utc)
            metrics = _metrics()
            metrics.integrity_verification_seconds.observe(duration)
            metrics.integrity_last_verification.set(now.timestamp())
            self.last = {"verified_at": now.isoformat(), "objects_verified": verified,
                         "duration_seconds": round(duration, 3), "n1_reachable": True}

    async def _check_chains(self):
        async with self.app.state.db.connection() as conn:
            cur = await conn.execute(_CUSTODY_BROKEN)
            self.chains["custody"] = (await cur.fetchone())[0] == 0
            self.chains["audit"] = await audit.chain_valid(conn)
        for chain, valid in self.chains.items():
            _metrics().chain_valid.labels(chain=chain).set(int(valid))

    async def _check_objects(self):
        async with self.app.state.db.connection() as conn:
            rows = [Row(values) for values in await (await conn.execute(_ROWS)).fetchall()]
        latest = await background.run(self.app, "integrity", latest_versions, "n1")
        suspects, others = plan(rows, latest)
        healthy, verified = [], 0
        for group, budget in ((suspects, None), (others, BUDGET_S)):
            if not group:
                continue
            found = await background.run(self.app, "integrity", digests, "n1", [row.key for row in group], budget)
            verified += len(found)
            _metrics().integrity_objects_verified.inc(len(found))
            for row, digest in zip(group, found):
                if digest == row.expected and row.status != "corrupt":
                    healthy.append(row.seq)
                    continue
                try:
                    await self._repair(row, digest)
                except Exception as exc:  # noqa: BLE001 - incident stays open and is retried next pass
                    _log.error("repair failed: %s", type(exc).__name__)
        async with self.app.state.db.connection() as conn:
            await conn.execute(
                "UPDATE custody SET last_verified_at = now(), integrity_status = "
                "CASE integrity_status WHEN 'pending' THEN 'valid' ELSE integrity_status END WHERE seq IN "
                # Ordered locks: replication updates the same rows.
                "(SELECT seq FROM custody WHERE seq = ANY(%s) ORDER BY seq FOR NO KEY UPDATE)",
                (healthy,))
        return verified

    async def _repair(self, row, found):
        incident = await self._open_incident(row, found)
        source, version = None, row.n1
        if found != row.expected:
            source, version = await asyncio.to_thread(self._restore, row)
            if source is None:
                _log.error("no healthy copy available, incident %s stays open", incident)
                return
        # found == expected here means a previous pass repaired N1 but could not close the incident.
        async with self.app.state.db.connection() as conn, conn.transaction():
            await conn.execute(
                "UPDATE integrity_incidents SET status = 'restored', resolved_at = now() WHERE id = %s", (incident,))
            await conn.execute(
                "UPDATE custody SET integrity_status = 'restored', last_verified_at = now(), "
                "storage = jsonb_set(storage, '{n1}', coalesce(storage->'n1', '{}') || "
                "jsonb_build_object('key', %s::text, 'version_id', %s::text, 'sha256', %s::text)) WHERE seq = %s",
                (row.key, version, row.expected, row.seq))
            await audit.append(conn, "restore", "success", details={
                "incident_id": incident, "batch_id": row.batch_id, "source": source, "target": "n1",
                "sha256": row.expected})
        if source:
            _metrics().restorations.labels(source=source, target="n1").inc()

    async def _open_incident(self, row, found):
        """Id of the open incident for this object, created and audited the first time."""
        async with self.app.state.db.connection() as conn, conn.transaction():
            cur = await conn.execute(
                "SELECT id FROM integrity_incidents WHERE batch_id = %s AND node = 'n1' AND status = 'open'",
                (row.batch_id,))
            known = await cur.fetchone()
            if known:
                return known[0]
            cur = await conn.execute(
                "INSERT INTO integrity_incidents (batch_id, node, object_key, expected_sha256, found_sha256) "
                "VALUES (%s, 'n1', %s, %s, %s) RETURNING id", (row.batch_id, row.key, row.expected, found))
            incident = (await cur.fetchone())[0]
            await conn.execute("UPDATE custody SET integrity_status = 'corrupt' WHERE seq = %s", (row.seq,))
            await audit.append(conn, "integrity_incident", "failed", details={
                "incident_id": incident, "batch_id": row.batch_id, "node": "n1",
                "expected_sha256": row.expected, "found_sha256": found})
        _metrics().integrity_incidents.inc()
        return incident

    def _restore(self, row):
        """Copy the healthy object back to N1 from N2, or from N3 if N2 cannot provide it."""
        clients = self.app.state.minio
        for source, version in (("n2", row.n2), ("n3", row.n3)):
            try:
                # The recorded version is the WORM-locked original, even if a newer one was added on top.
                data, digest = fetch(clients[source], row.key, version)
            except Unreachable:
                continue
            if digest != row.expected:
                continue
            result = clients["n1"].put_object(BUCKET, row.key, BytesIO(data), len(data),
                                              content_type="application/json")
            if fetch(clients["n1"], row.key)[1] != row.expected:
                raise RuntimeError("N1 still differs after the copy")
            return source, result.version_id
        return None, None


def _metrics():
    from app.main import metrics  # late import: main.py imports this package
    return metrics
