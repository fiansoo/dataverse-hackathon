"""Run from socle/api with python -m unittest app.storage.test_storage."""
import asyncio
import base64
import hashlib
import io
import json
import os
import runpy
import unittest
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from minio.error import S3Error

from .. import hklib, main
from . import chain, clean, hot, recovery, status, store_batch

KIT = Path(__file__).resolve().parents[3] / "docs" / "KIT"


def load(name):
    return json.loads((KIT / name).read_bytes())


class Node:
    def __init__(self):
        self.files = {}

    def put_object(self, bucket, key, stream, length, content_type):
        data = stream.read()
        assert len(data) == length
        self.files[key] = data
        return SimpleNamespace(version_id="v1")

    def get_object(self, bucket, key):
        if key not in self.files:
            raise S3Error("NoSuchKey", "missing", key, None, None, None)
        response = io.BytesIO(self.files[key])
        response.release_conn = lambda: None
        return response

    def stat_object(self, bucket, key):
        return SimpleNamespace(version_id="v1")

    def list_objects(self, bucket, recursive):
        return [SimpleNamespace(size=len(data)) for data in self.files.values()]

    def get_object_lock_config(self, bucket):
        return SimpleNamespace(mode="COMPLIANCE")


class Pool:
    """Simulate transaction boundaries and the advisory lock, without parsing SQL."""
    def __init__(self):
        self.lock = asyncio.Lock()
        self.links = []
        self.rows = []
        self.keys = {}
        self.queue = {}

    @asynccontextmanager
    async def connection(self):
        conn = MagicMock()
        rows = []
        link = {}
        locked = False

        async def execute(sql, args=None, binary=False):
            nonlocal locked
            result = None
            if "SELECT subject_pseudo, wrapped_key" in sql:
                values = [(subject, self.keys[subject]) for subject in args[0] if subject in self.keys]
                return SimpleNamespace(fetchall=AsyncMock(return_value=values))
            elif "INSERT INTO subject_keys" in sql:
                for subject, wrapped in zip(*args, strict=True):
                    self.keys.setdefault(subject, wrapped)
            elif "pg_advisory_xact_lock" in sql:
                await self.lock.acquire()
                locked = True
            elif "INSERT INTO custody" in sql:
                # The real formula is SQL: api/tests/test_integrity.py compares it with hklib.
                await asyncio.sleep(0)
                link.update(args, previous_hash=self.links[-1]["current_hash"] if self.links else args["genesis"])
                link["current_hash"] = hklib.custody_hash(*(link[k] for k in (
                    "previous_hash", "batch_id", "payload_hash", "merkle_root", "created_at", "source_module",
                    "pow_nonce", "pow_difficulty")))
            elif "INSERT INTO replication_outbox" in sql:
                batch_id, body, manifest, digest = args
                self.queue[batch_id] = [body, manifest, digest, {}]
            elif "FROM replication_outbox WHERE NOT" in sql:
                node, limit = args
                result = [(batch_id, 0) for batch_id, item in self.queue.items()
                          if node not in item[3]][:limit]
                return SimpleNamespace(fetchall=AsyncMock(return_value=result))
            elif "SELECT archive, manifest, object_hash" in sql:
                result = tuple(self.queue[args[0]][:3])
            elif "UPDATE replication_outbox SET completed" in sql:
                for batch_id, result in args[0].obj.items():
                    self.queue[batch_id][3].update(result)
            elif "UPDATE custody" in sql:
                for batch_id, result in args[0].obj.items():
                    target = next(item for item in self.links if item["batch_id"] == batch_id)
                    target.setdefault("storage", {}).update(result)
            elif "DELETE FROM replication_outbox" in sql:
                for batch_id in args[0]:
                    if set(self.queue[batch_id][3]) == {"n1", "n2", "n3"}:
                        del self.queue[batch_id]
            elif "synchronous_commit" not in sql and "FOR NO KEY UPDATE" not in sql:
                raise AssertionError("Unexpected query")
            return SimpleNamespace(fetchone=AsyncMock(return_value=result))

        conn.execute = execute
        conn.commit = AsyncMock()
        copy = AsyncMock()
        copy.write.side_effect = lambda text: rows.extend(
            dict(zip(hot.COLUMNS, line.split("\t"), strict=True)) for line in text.decode().splitlines())
        cursor = conn.cursor.return_value.__aenter__.return_value
        cursor.copy = MagicMock()
        cursor.copy.return_value.__aenter__.return_value = copy
        conn.cursor.return_value.__aenter__.return_value.executemany = AsyncMock(
            side_effect=lambda sql, data: rows.extend(data)
        )
        try:
            yield conn
            self.rows.extend(rows)
            if link:
                self.links.append(link)
        finally:
            if locked:
                self.lock.release()


class Storage(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.pool = Pool()
        self.nodes = {n: Node() for n in ("n1", "n2", "n3")}
        self.settings = SimpleNamespace(hmac_key=os.urandom(32).hex(), master_key=os.urandom(32).hex())
        state = SimpleNamespace(db=self.pool, minio=self.nodes, settings=self.settings)
        self.enterContext(patch.object(main.app, "state", state))
        self.batch = load("sample-corpus/03-secret-leak-batch.json")

    def test_vectors(self):
        vector = load("test-vectors/merkle.json")
        proof = chain.proofs(hklib.canonical_json(vector["events"]))
        self.assertEqual(proof["leaves"], vector["leaves_hex"])
        self.assertEqual(proof["merkle_root"], vector["root_hex"])
        vector = load("test-vectors/custody.json")
        self.assertEqual(hklib.custody_hash(**vector["fields"]), vector["current_hash"])
        self.assertEqual(clean.redact('PWD: x; bearer y; X-API-Key: z; session_id=q')[1],
                         dict(password=1, token=1, key=1, cookie=1))

    async def test_leaks_and_archive(self):
        batch = self.batch
        original = hklib.canonical_json(batch)
        await store_batch(batch)
        for node in ("n1", "n2", "n3"):
            await recovery.process_node(main.app, node)
        self.assertTrue(original == hklib.canonical_json(batch))
        self.assertEqual(len(self.pool.rows), 8)
        markers = " ".join(row["content_masked"] for row in self.pool.rows)
        for kind in ("token", "password", "cookie", "key"):
            self.assertEqual(markers.count(f"[SECRET:{kind}]"), 2)
        name = batch["batch_id"] + ".json"
        body = self.nodes["n1"].files["batches/" + name]
        archived = json.loads(body)
        self.assertEqual(archived["public_key"], batch["public_key"])
        self.assertEqual(archived["signature"], batch["signature"])
        # ECDSA signs SHA-256(canonical logs); its digest is retained separately.
        hklib.load_public_key(archived["public_key"]).verify(
            base64.b64decode(archived["signature"]),
            bytes.fromhex(self.pool.links[0]["payload_hash"]),
            ec.ECDSA(utils.Prehashed(hashes.SHA256())),
        )
        digest = hklib.sha256_hex(body)
        for node, client in self.nodes.items():
            self.assertTrue(body == client.files["batches/" + name])
            self.assertEqual(self.pool.links[0]["storage"][node]["sha256"], digest)
            if node != "n1":
                manifest = json.loads(client.files["manifests/" + name])
                self.assertEqual(manifest["object_hash"], digest)
                self.assertEqual(manifest["payload_hash"], batch["payload_hash"])
            stored = b"".join(client.files.values()) + hklib.canonical_json(self.pool.rows)
            for event in batch["logs"]:
                for field in (*clean.PERSONAL, "free_text"):
                    self.assertFalse(event[field].encode() in stored)
        master = AESGCM(hashlib.sha256(self.settings.master_key.encode()).digest())
        for event, row in zip(batch["logs"], json.loads(body)["logs"], strict=True):
            subject = hklib.pseudonym(self.settings.hmac_key, event["subject_id"])
            wrapped = self.pool.keys[subject]
            key = master.decrypt(wrapped[:12], wrapped[12:], subject.encode())
            data = base64.b64decode(row["personal_encrypted"])
            aad = hklib.canonical_json([batch["batch_id"], event["log_id"], subject])
            recovered = json.loads(AESGCM(key).decrypt(data[:12], data[12:], aad))
            self.assertTrue(recovered == {k: event[k] for k in clean.PERSONAL})
        report = await status.storage_status()
        schema = load("contracts/storage-status.schema.json")
        for node, info in report["nodes"].items():
            self.assertTrue(set(schema["$defs"]["node"]["required"]) <= info.keys())
            self.assertEqual(info["object_count"], 1 if node == "n1" else 2)

    async def test_erasure(self):
        event = self.batch["logs"][0]
        subject = hklib.pseudonym(self.settings.hmac_key, event["subject_id"])
        self.pool.keys[subject] = None
        await store_batch(self.batch)
        for node in ("n1", "n2", "n3"):
            await recovery.process_node(main.app, node)
        self.assertIsNone(self.pool.keys[subject])
        key = "batches/" + self.batch["batch_id"] + ".json"
        self.assertIsNone(json.loads(self.nodes["n1"].files[key])["logs"][0]["personal_encrypted"])

    async def test_failure_queues_recovery(self):
        self.nodes["n2"].put_object = MagicMock(side_effect=OSError)
        await store_batch(self.batch)
        await asyncio.gather(*(recovery.process_node(main.app, n) for n in ("n1", "n2", "n3")))
        self.assertEqual(set(self.pool.queue[self.batch["batch_id"]][3]), {"n1", "n3"})
        self.assertEqual(len(self.pool.links), 1)
        self.assertEqual(len(self.pool.rows), len(self.batch["logs"]))

    async def test_replication_after_a_restart_or_a_failure(self):
        """Without the recent copies, the outbox alone is enough, and an object already there is kept."""
        await store_batch(self.batch)
        recovery._recent.clear()
        key = "batches/" + self.batch["batch_id"] + ".json"
        self.nodes["n2"].files[key] = self.pool.queue[self.batch["batch_id"]][0]
        self.nodes["n2"].put_object = MagicMock(side_effect=OSError)
        await asyncio.gather(*(recovery.process_node(main.app, n) for n in ("n1", "n2", "n3")))
        self.assertEqual(set(self.pool.links[0]["storage"]), {"n1", "n3"})
        del self.nodes["n2"].put_object
        await recovery.process_node(main.app, "n2")
        self.assertEqual(self.pool.queue, {})
        self.assertEqual(len({self.nodes[n].files[key] for n in self.nodes}), 1)

    async def test_store_returns_without_contacting_minio(self):
        for node in self.nodes.values():
            node.put_object = MagicMock(side_effect=AssertionError("unexpected MinIO access"))
        await store_batch(self.batch)
        self.assertIn(self.batch["batch_id"], self.pool.queue)
        for node in self.nodes.values():
            node.put_object.assert_not_called()

    async def test_parallel_workers_preserve_all_node_results(self):
        await store_batch(self.batch)
        await asyncio.gather(*(recovery.process_node(main.app, node) for node in ("n1", "n2", "n3")))
        self.assertNotIn(self.batch["batch_id"], self.pool.queue)
        self.assertEqual(set(self.pool.links[0]["storage"]), {"n1", "n2", "n3"})
        key = "batches/" + self.batch["batch_id"] + ".json"
        self.assertEqual(self.nodes["n1"].files[key], self.nodes["n2"].files[key])
        self.assertEqual(self.nodes["n1"].files[key], self.nodes["n3"].files[key])

    async def test_concurrent_generator(self):
        generator = runpy.run_path(str(KIT / "generator-dev/hk2026_generator.py"))
        key = generator["derive_dev_private_key"]()
        batches = [generator["generate_batch"](
            seed=i, count=3, scenario="mixed", created_at=datetime.now(timezone.utc),
            difficulty=6, private_key=key) for i in range(100)]
        by_id = {b["batch_id"]: b for b in batches}
        await asyncio.gather(*(store_batch(b) for b in batches))
        self.assertEqual(len(self.pool.links), 100)
        self.assertEqual(len(self.pool.rows), 300)
        previous = "0" * 64
        for link in self.pool.links:
            batch = by_id.pop(link["batch_id"])
            root = hklib.merkle_root(hklib.merkle_leaves(batch["logs"]))
            self.assertEqual(link["merkle_root"], root)
            self.assertEqual(link["previous_hash"], previous)
            previous = hklib.custody_hash(previous, batch["batch_id"], batch["payload_hash"],
                                         root, batch["created_at"], batch["source_module"],
                                         batch["pow_nonce"], batch["pow_difficulty"])
            self.assertEqual(link["current_hash"], previous)
