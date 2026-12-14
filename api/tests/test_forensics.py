"""SUJET.md part 5 checklist over HTTP: real app and TimescaleDB, in-memory MinIO stand-ins.

Needs an EMPTY database with the db/migrations files and the HK_* variables, inside the API image:
    HK_TEST_DB=1 python -m unittest discover -s api/tests -p test_forensics.py
"""

import asyncio
import json
import os
import runpy
import unittest
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from unittest.mock import patch

from test_integrity import ROOT, Node, wait_for_replication  # also puts api/ on sys.path

REASON = "Investigation of a brute force attack"


@unittest.skipUnless(os.environ.get("HK_TEST_DB"), "needs a test database (HK_TEST_DB=1)")
class Forensics(unittest.IsolatedAsyncioTestCase):
    async def sql(self, query, *args):
        async with self.app.state.db.connection() as conn:
            cur = await conn.execute(query, args)
            return await cur.fetchall() if cur.description else None

    async def http(self, method, path, headers=None, data=None, **params):
        def call():
            url = f"http://127.0.0.1:18081{path}" + ("?" + urllib.parse.urlencode(params) if params else "")
            request = urllib.request.Request(url, method=method, data=data)
            for name, value in (headers or {}).items():
                request.add_header(name, value.encode().decode("latin-1"))
            try:
                with urllib.request.urlopen(request, timeout=20) as r:
                    return r.status, json.loads(r.read())
            except urllib.error.HTTPError as e:
                return e.code, json.loads(e.read())
        return await asyncio.to_thread(call)

    async def search(self, q, extra=None, case="CASE-1", **params):
        headers = {"X-HK-Role": "investigator", "X-HK-Case-ID": case, "X-HK-Reason": REASON} | (extra or {})
        return await self.http("GET", "/forensics/search", {k: v for k, v in headers.items() if v}, q=q, **params)

    async def last_audit(self):
        return (await self.sql("SELECT action, result, details FROM audit_log ORDER BY seq DESC LIMIT 1"))[0]

    async def test_part_5(self):
        import uvicorn
        from app import hklib, main

        self.app = main.app
        with patch.object(main, "Minio", Node), patch.object(main.background, "start", return_value=None):
            server = uvicorn.Server(uvicorn.Config(main.app, port=18081, log_level="error"))
            serving = asyncio.create_task(server.serve())
            while not server.started:
                await asyncio.sleep(0.1)
        await self.app.state.db.wait()
        settings = self.app.state.settings
        both = {"X-HK-Approval-A": settings.approval_a, "X-HK-Approval-B": settings.approval_b}
        jury = {"Authorization": f"Bearer {settings.jury_token}"}
        gen = runpy.run_path(str(ROOT / "docs/KIT/generator-dev/hk2026_generator.py"))
        batches = []
        for seed, count in ((1, 37), (2, 500), (3, 500), (4, 500)):
            batches.append(gen["generate_batch"](
                seed=seed, count=count, scenario="mixed", difficulty=6, created_at=datetime.now(timezone.utc),
                private_key=gen["derive_dev_private_key"]()))
            code, _ = await self.http("POST", "/ingest/batch", data=json.dumps(batches[-1]).encode())
            self.assertEqual(code, 202)
        await wait_for_replication(self.app, batches)
        await self.app.state.verifier.run_once()
        batch, event = batches[0], batches[0]["logs"][36]
        personal = ("src_ip", "dst_ip", "subject_id", "actor")

        # Without role, case or a 20-300 character reason: 403 and an audit row.
        for extra, cause in (({"X-HK-Role": ""}, "role"), ({"X-HK-Role": "admin"}, "role"),
                             ({"X-HK-Case-ID": ""}, "case"), ({"X-HK-Case-ID": "  "}, "case"),
                             ({"X-HK-Reason": ""}, "reason"), ({"X-HK-Reason": "too short"}, "reason"),
                             ({"X-HK-Reason": "x" * 301}, "reason")):
            code, body = await self.search(event["log_id"], extra)
            self.assertEqual((code, body["reason"]), (403, cause))
            action, result, details = await self.last_audit()
            self.assertEqual((action, result, details["cause"]), ("forensic_denied", "denied", cause))
        # 20 accented characters are 40 bytes: counted as characters.
        self.assertEqual((await self.search(event["log_id"], {"X-HK-Reason": "é" * 20}))[0], 200)
        self.assertEqual((await self.search(event["log_id"], {"X-HK-Reason": "é" * 160}))[0], 200)

        # Masked result, Merkle proof checked independently from the batch as it was sent.
        code, body = await self.search(event["log_id"])
        self.assertEqual(code, 200)
        schema = json.loads((ROOT / "docs/KIT/contracts/forensic-proof.schema.json").read_text())
        self.assertLessEqual(set(schema["required"]), body.keys())
        for part in ("log", "merkle_proof", "custody"):
            self.assertLessEqual(set(schema["properties"][part]["required"]), body[part].keys())
        root = hklib.merkle_root(hklib.merkle_leaves(batch["logs"]))
        proof = body["merkle_proof"]
        self.assertEqual(proof["leaf_hash"], hklib.sha256_hex(hklib.canonical_json(event)))
        self.assertTrue(proof["valid"] and proof["root"] == root)
        self.assertTrue(hklib.verify_merkle_proof(proof["leaf_hash"], proof["siblings"], root))
        custody = body["custody"]
        self.assertEqual((custody["storage_nodes"], custody["chain_valid"], custody["signature_valid"],
                          custody["integrity_status"]), (["n1", "n2", "n3"], True, True, "valid"))
        for field in personal:
            self.assertNotIn(event[field], json.dumps(body))

        # Every kind of identifier.
        link = (await self.sql("SELECT payload_hash, current_hash, storage#>>'{n1,sha256}' FROM custody "
                               "WHERE batch_id = %s", batch["batch_id"]))[0]
        for q in (batch["batch_id"], batch["batch_id"].upper(), root, *link):
            code, body = await self.search(q)
            self.assertEqual((code, len(body["results"])), (200, 37))
        self.assertEqual((await self.search(proof["leaf_hash"]))[1]["log"]["log_id"], event["log_id"])
        for field in ("src_ip", "dst_ip"):
            q = hklib.pseudonym(settings.hmac_key, event[field])
            results = (await self.search(q, limit=100))[1]["results"]
            self.assertTrue(all(q in r["log"]["content"] and r["merkle_proof"]["valid"] for r in results))
            self.assertTrue(results)
        self.assertEqual((await self.search("0" * 64))[0], 404)
        self.assertEqual((await self.search(event["src_ip"]))[0], 422)

        # One approval: refused. Both: decrypted and audited.
        for partial in ({"X-HK-Approval-A": settings.approval_a}, {"X-HK-Approval-B": settings.approval_b},
                        both | {"X-HK-Approval-B": "wrong"},
                        {"X-HK-Approval-A": settings.approval_b, "X-HK-Approval-B": settings.approval_a}):
            code, body = await self.search(event["log_id"], partial)
            self.assertEqual((code, body["reason"]), (403, "approval"))
        code, body = await self.search(event["log_id"], both)
        content = json.loads(body["log"]["content"])
        self.assertEqual((code, {f: content[f] for f in personal}), (200, {f: event[f] for f in personal}))
        self.assertEqual((await self.last_audit())[:2], ("forensic_decrypt", "allowed"))

        # Mass export: page size, wildcards, then many pages on one case. Single lookups keep working.
        for q, params, extra in ((batch["batch_id"], {"limit": 101}, {}), ("*", {}, {}), ("", {}, {}),
                                 (batch["batch_id"], {"limit": 21}, both)):
            code, body = await self.search(q, extra, **params)
            self.assertEqual((code, body["reason"]), (403, "export"))
        seen, codes = set(), []
        for big in batches[1:]:
            for page in range(1, 6):
                code, body = await self.search(big["batch_id"], case="CASE-EXPORT", page=page)
                codes.append(code)
                seen |= {r["log"]["log_id"] for r in body.get("results", ())}
        self.assertEqual(codes, [200] * 10 + [429] * 5)
        self.assertEqual(len(seen), 1000)  # pages neither overlap nor skip
        self.assertEqual((await self.last_audit())[:2], ("export", "denied"))
        self.assertEqual((await self.search(event["log_id"], case="CASE-EXPORT"))[0], 200)

        # Erasure: jury token and both approvals.
        path = f"/privacy/erase/{event['subject_id']}"
        before = [{k: list(map(tuple, v)) for k, v in self.app.state.minio[n].versions.items()} for n in ("n1", "n2", "n3")]
        chain = await self.sql("SELECT previous_hash, current_hash, merkle_root FROM custody ORDER BY seq")
        for headers in ({}, jury, both, jury | {"X-HK-Approval-A": settings.approval_a}):
            self.assertEqual((await self.http("POST", path, headers))[0], 403)
        self.assertEqual((await self.http("GET", f"/privacy/status/{event['subject_id']}"))[1], {"erased": False})
        code, body = await self.http("POST", path, jury | both)
        self.assertEqual((code, body["status"]), (200, "erased"))
        self.assertEqual((await self.http("POST", path, jury | both))[1]["destroyed_at"], body["destroyed_at"])
        self.assertEqual((await self.http("POST", "/privacy/erase/nobody", jury | both))[0], 404)
        self.assertEqual((await self.http("GET", f"/privacy/status/{event['subject_id']}"))[1], {"erased": True})
        self.assertEqual((await self.http("GET", "/privacy/status/nobody"))[1], {"erased": False})
        pseudo = hklib.pseudonym(settings.hmac_key, event["subject_id"])
        self.assertEqual(await self.sql("SELECT wrapped_key, destroyed_at IS NOT NULL FROM subject_keys "
                                        "WHERE subject_pseudo = %s", pseudo), [(None, True)])

        # Unreadable even with both approvals, while others still decrypt; proofs and archives are intact.
        code, body = await self.search(event["log_id"], both)
        self.assertEqual((code, body["log"]["decrypted"], body["custody"]["integrity_status"]), (200, False, "erased"))
        self.assertTrue(body["merkle_proof"]["valid"])
        for field in personal:
            self.assertNotIn(event[field], json.dumps(body))
        other = next(e for e in batch["logs"] if e["subject_id"] != event["subject_id"])
        self.assertTrue((await self.search(other["log_id"], both))[1]["log"]["decrypted"])
        self.assertEqual(before, [{k: list(map(tuple, v)) for k, v in self.app.state.minio[n].versions.items()}
                                  for n in ("n1", "n2", "n3")])
        self.assertEqual(chain, await self.sql("SELECT previous_hash, current_hash, merkle_root FROM custody ORDER BY seq"))

        # Audit: personal data typed by an investigator is masked, the log is readable and its chain intact.
        await self.search(event["log_id"], {"X-HK-Reason": f"Looking for {event['actor']} at {event['src_ip']}, {event['subject_id']}"},
                          case=event["src_ip"])
        journal = json.dumps(await self.sql("SELECT action, role, case_id, reason, details::text FROM audit_log"))
        for logged in batch["logs"]:
            for field in personal:
                self.assertNotIn(logged[field], journal)
        self.assertEqual((await self.http("GET", "/audit/access"))[0], 403)
        role = {"X-HK-Role": "investigator"}
        code, body = await self.http("GET", "/audit/access", role, action="erase", result="success", limit=1)
        self.assertEqual((code, len(body["entries"]), body["has_more"]), (200, 1, True))
        self.assertEqual(body["entries"][0]["details"]["subject_pseudo"], pseudo)
        self.assertEqual((await self.http("GET", "/audit/access", role, limit=1000))[0], 403)
        await self.app.state.verifier.run_once()
        self.assertEqual(self.app.state.verifier.chains, {"custody": True, "audit": True})

        # An altered row is reported as an invalid proof.
        await self.sql("UPDATE events SET leaf_hash = %s WHERE log_id = %s", "0" * 64, event["log_id"])
        self.assertFalse((await self.search(event["log_id"]))[1]["merkle_proof"]["valid"])

        server.should_exit = True
        await serving


if __name__ == "__main__":
    unittest.main()
