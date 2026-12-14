"""Run from socle/api with python -m unittest app.storage.test_storage."""
import asyncio
import base64
import hashlib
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

from .. import hklib, main
from . import chain, clean, hot, outbox, status, store_batch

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

    @asynccontextmanager
    async def connection(self):
        conn = MagicMock()
        rows = []
        link = {}
        locked = False

        async def execute(sql, args=None):
            nonlocal locked
            result = None
            if "INSERT INTO subject_keys" in sql:
                for subject, wrapped in zip(*args, strict=True):
                    self.keys.setdefault(subject, wrapped)
            elif "SELECT subject_pseudo, wrapped_key" in sql:
                result = [(s, self.keys[s]) for s in args[0] if s in self.keys]
            elif "pg_advisory_xact_lock" in sql:
                await self.lock.acquire()
                locked = True
            elif "SELECT current_hash" in sql:
                if self.links:
                    result = (self.links[-1]["current_hash"],)
                await asyncio.sleep(0)
            elif "INSERT INTO custody" in sql:
                link.update(args)
            elif "UPDATE custody" in sql:
                link["storage"] = args[0].obj
            else:
                raise AssertionError("Unexpected query")
            return SimpleNamespace(fetchone=AsyncMock(return_value=result), fetchall=AsyncMock(return_value=result))

        conn.execute = execute
        copy = AsyncMock()
        copy.write.side_effect = lambda text: rows.extend(
            dict(zip(hot.COLUMNS, line.split("\t"), strict=True)) for line in text.splitlines())
        cursor = conn.cursor.return_value.__aenter__.return_value
        cursor.copy = MagicMock()
        cursor.copy.return_value.__aenter__.return_value = copy
        try:
            yield conn
            self.rows.extend(rows)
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
        proof = chain.proofs(vector["events"])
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
        self.assertIsNone(self.pool.keys[subject])
        key = "batches/" + self.batch["batch_id"] + ".json"
        self.assertIsNone(json.loads(self.nodes["n1"].files[key])["logs"][0]["personal_encrypted"])

    async def test_failure_queues_recovery(self):
        self.nodes["n2"].put_object = MagicMock(side_effect=OSError)
        with patch.object(outbox, "enqueue", new_callable=AsyncMock) as enqueue:
            await store_batch(self.batch)
        enqueue.assert_awaited_once()
        self.assertEqual(len(self.pool.links), 1)
        self.assertEqual(len(self.pool.rows), len(self.batch["logs"]))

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
