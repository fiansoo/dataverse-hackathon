"""Integrity checker end to end: real app and TimescaleDB, in-memory versioned MinIO stand-ins.

Needs an EMPTY database with the db/migrations files and the HK_* variables, inside the API image:
    HK_TEST_DB=1 python -m unittest discover -s api/tests -p test_integrity.py
"""

import asyncio
import io
import json
import os
import runpy
import sys
import time
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "api"))


class Node:
    """Versioned bucket. versions[key] = [[version_id, bytes or None for a delete marker], ...]"""

    def __init__(self, *_, **__):
        self.versions, self.count, self.down = {}, 0, False

    def _up(self):
        if self.down:
            raise ConnectionError("node down")

    def put_object(self, bucket, key, stream, length, content_type=None):
        self._up()
        self.count += 1
        self.versions.setdefault(key, []).append([f"v{self.count}", stream.read()])
        return NS(version_id=f"v{self.count}")

    def get_object(self, bucket, key, version_id=None):
        from minio.error import S3Error
        self._up()
        found = [v for v in self.versions.get(key, []) if version_id in (None, v[0])]
        if not found or found[-1][1] is None:
            raise S3Error("NoSuchKey", "missing", key, "", "", None)
        response = io.BytesIO(found[-1][1])
        response.release_conn = lambda: None
        return response

    def stat_object(self, bucket, key):
        self._up()
        return NS(version_id=self.versions[key][-1][0])

    def list_objects(self, bucket, prefix="", recursive=False, include_version=False):
        self._up()
        for key, versions in list(self.versions.items()):
            for version_id, data in versions:
                if key.startswith(prefix):
                    yield NS(object_name=key, version_id=version_id, size=len(data or b""),
                             is_latest=str(version_id == versions[-1][0]).lower(), is_delete_marker=data is None)

    def bucket_exists(self, bucket):
        self._up()
        return True

    def get_object_lock_config(self, bucket):
        self._up()
        return NS(mode="COMPLIANCE")


async def wait_for_replication(app, batches):
    batch_ids = [batch["batch_id"] for batch in batches]
    async with asyncio.timeout(5):
        while True:
            async with app.state.db.connection() as conn:
                cursor = await conn.execute(
                    "SELECT count(*) FROM custody WHERE batch_id = ANY(%s::uuid[]) "
                    "AND storage ?& ARRAY['n1','n2','n3']", (batch_ids,),
                )
                if (await cursor.fetchone())[0] == len(batch_ids):
                    return
            await asyncio.sleep(0.05)


@unittest.skipUnless(os.environ.get("HK_TEST_DB"), "needs a test database (HK_TEST_DB=1)")
class Integrity(unittest.IsolatedAsyncioTestCase):
    async def sql(self, query, *args):
        async with self.app.state.db.connection() as conn:
            cur = await conn.execute(query, args)
            return await cur.fetchall() if cur.description else None

    async def http(self, method, path, token=None):
        def call():
            request = urllib.request.Request(f"http://127.0.0.1:18080{path}", method=method)
            if token:
                request.add_header("Authorization", f"Bearer {token}")
            try:
                with urllib.request.urlopen(request, timeout=20) as r:
                    return r.status, r.read().decode()
            except urllib.error.HTTPError as e:
                return e.code, e.read().decode()
        return await asyncio.to_thread(call)

    async def metric(self, name):
        text = (await self.http("GET", "/metrics"))[1]
        return next(float(line.split()[-1]) for line in text.splitlines() if line.startswith(name + " "))

    async def check_restored(self, key, incidents):
        self.assertEqual(self.n1.versions[key][-1][1], self.n2.versions[key][0][1])
        rows = await self.sql("SELECT status, resolved_at IS NOT NULL FROM integrity_incidents WHERE object_key = %s", key)
        self.assertEqual(rows, [("restored", True)] * incidents)

    async def test_detect_and_repair(self):
        import uvicorn
        from app import audit, hklib, main
        from app.integrity.verifier import Unreachable
        from app.storage import store_batch

        self.app = main.app
        with patch.object(main, "Minio", Node), patch.object(main.background, "start", return_value=None):
            server = uvicorn.Server(uvicorn.Config(main.app, port=18080, log_level="error"))
            serving = asyncio.create_task(server.serve())
            while not server.started:
                await asyncio.sleep(0.1)
        await self.app.state.db.wait()
        self.n1, self.n2, self.n3 = (self.app.state.minio[n] for n in ("n1", "n2", "n3"))
        verifier = self.app.state.verifier
        gen = runpy.run_path(str(ROOT / "docs/KIT/generator-dev/hk2026_generator.py"))
        batches = [gen["generate_batch"](seed=i, count=20, scenario="mixed", difficulty=6,
                                         private_key=gen["derive_dev_private_key"](),
                                         created_at=datetime.now(timezone.utc)) for i in range(8)]
        for batch in batches:
            await store_batch(batch)
        keys = [f"batches/{b['batch_id']}.json" for b in batches]

        await wait_for_replication(self.app, batches)

        # Healthy: everything valid, and the SQL chain formula agrees with hklib.
        await verifier.run_once()
        self.assertEqual(await self.sql("SELECT DISTINCT integrity_status FROM custody"), [("valid",)])
        self.assertEqual(verifier.chains, {"custody": True, "audit": True})
        previous = hklib.GENESIS_HASH
        for batch, (current,) in zip(batches, await self.sql("SELECT current_hash FROM custody ORDER BY seq")):
            previous = hklib.custody_hash(
                previous, batch["batch_id"], batch["payload_hash"],
                hklib.merkle_root(hklib.merkle_leaves(batch["logs"])), batch["created_at"],
                batch["source_module"], batch["pow_nonce"], batch["pow_difficulty"])
            self.assertEqual(current, previous)

        # One byte changed through the S3 API, plus a fake hash next to it: the background loop repairs it.
        evil = bytearray(self.n1.versions[keys[0]][-1][1])
        evil[50] ^= 1
        self.n1.put_object("logs", keys[0], io.BytesIO(bytes(evil)), 0)
        self.n1.put_object("logs", keys[0] + ".sha256", io.BytesIO(hklib.sha256_hex(bytes(evil)).encode()), 0)
        started = time.monotonic()
        while not await self.sql("SELECT 1 FROM integrity_incidents WHERE status = 'restored'"):
            self.assertLess(time.monotonic() - started, 15)
            await asyncio.sleep(0.2)
        print(f"detected and repaired in {time.monotonic() - started:.1f} s")
        await self.check_restored(keys[0], 1)
        self.assertEqual(await self.sql("SELECT action, result FROM audit_log ORDER BY seq"),
                         [("integrity_incident", "failed"), ("restore", "success")])
        self.assertEqual(await self.metric("hk_integrity_incidents_total"), 1)
        self.assertEqual(await self.metric('hk_restorations_total{source="n2",target="n1"}'), 1)

        # Damage on disk (same version id), then a deleted object.
        self.n1.versions[keys[1]][-1][1] = bytes(evil)
        self.n1.versions[keys[2]].append(["gone", None])
        await verifier.run_once()
        await self.check_restored(keys[1], 1)
        await self.check_restored(keys[2], 1)

        # A bad version added on top of the locked N2 object must not be copied to N1.
        self.n2.put_object("logs", keys[3], io.BytesIO(b"poison"), 0)
        self.n1.put_object("logs", keys[3], io.BytesIO(b"poison"), 0)
        await verifier.run_once()
        await self.check_restored(keys[3], 1)

        # No cold copy available: a single incident stays open, then closes when a node returns.
        self.n2.down = self.n3.down = True
        self.n1.put_object("logs", keys[4], io.BytesIO(b"evil"), 0)
        await verifier.run_once()
        await verifier.run_once()
        self.assertEqual(await self.sql("SELECT count(*) FROM integrity_incidents WHERE status = 'open'"), [(1,)])
        self.n3.down = False
        await verifier.run_once()
        await self.check_restored(keys[4], 1)
        self.assertEqual(await self.metric('hk_restorations_total{source="n3",target="n1"}'), 1)
        self.n2.down = False

        # N1 down is not a corruption.
        token = self.app.state.settings.jury_token
        self.n1.down = True
        with self.assertRaises(Unreachable):
            await verifier.run_once()
        self.assertEqual((await self.http("POST", "/integrity/verify", token))[0], 503)
        self.n1.down = False
        self.assertEqual(await self.sql("SELECT count(*) FROM integrity_incidents"), [(5,)])

        # Routes.
        self.assertEqual((await self.http("POST", "/integrity/verify"))[0], 403)
        self.assertEqual((await self.http("POST", "/integrity/verify", "wrong"))[0], 403)
        code, body = await self.http("POST", "/integrity/verify", token)
        report = json.loads(body)
        self.assertEqual((code, report["incidents"], report["restorations"]), (200, {"total": 5, "open": 0}, 5))
        self.assertEqual((await self.http("GET", "/integrity/status"))[0], 200)

        # Concurrent audit writes keep one chain; edited rows break it.
        async def add(i):
            async with self.app.state.db.connection() as conn, conn.transaction():
                await audit.append(conn, "test", "success", reason=f"é {i}", details={"b": 1, "a": [i, None]})
        await asyncio.gather(*(add(i) for i in range(30)))
        await verifier.run_once()
        self.assertEqual(verifier.chains, {"custody": True, "audit": True})
        for table, change, undo in (
                ("audit_log", "result = 'denied'", "result = 'success'"),
                ("custody", "pow_nonce = pow_nonce + 1", "pow_nonce = pow_nonce - 1")):
            row = f"WHERE seq = (SELECT max(seq) - 2 FROM {table})"
            await self.sql(f"UPDATE {table} SET {change} {row}")
            await verifier.run_once()
            self.assertFalse(verifier.chains[table.removesuffix("_log")])
            await self.sql(f"UPDATE {table} SET {undo} {row}")
        await verifier.run_once()
        self.assertEqual(verifier.chains, {"custody": True, "audit": True})

        server.should_exit = True
        await serving


if __name__ == "__main__":
    unittest.main()
