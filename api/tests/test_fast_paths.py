"""The fast paths must give exactly the results of the reference code. No database needed.

    python -m unittest discover -s api/tests -p test_fast_paths.py
"""
import copy
import json
import random
import runpy
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "api"))
from app import hklib  # noqa: E402
from app.ingest import checks, fast  # noqa: E402
from app.storage import chain  # noqa: E402

KIT = ROOT / "docs" / "KIT"
gen = runpy.run_path(str(KIT / "generator-dev/hk2026_generator.py"))
BATCH = gen["generate_batch"](seed=1, count=3, scenario="mixed", difficulty=6,
                              created_at=datetime.now(timezone.utc), private_key=gen["derive_dev_private_key"]())
DELETE = object()
ODD = [DELETE, None, True, False, 0, 6, 8, -1, 599, 600, 6.0, 8.0, 1e30, 10**30, "", "x", " ", [], {}, "http", "HTTP", "é" * 64,
       "é" * 65, "a" * 45, "a" * 46, "a" * 128, "a" * 129, "a" * 512, "a" * 513, "a" * 4097, "A" * 80, "A" * 80 + "=" * 3,
       "0" * 64, "0" * 64 + "\n", "\ud800", "a\x00b", "2026-01-01T12:00:00Z", "2026-13-01T12:00:00Z", "2026-02-30T12:00:00.5Z",
       "2026-01-01t12:00:00z", "2026-01-01T12:00:00+02:00", "2026-01-01T12:00:00", "2026-01-01T12:00:60Z", "٢٠٢٦-01-01T12:00:00Z",
       "2026-01-01T12:00:00Z\n", "123e4567-e89b-12d3-a456-426614174000", "123E4567-E89B-12D3-A456-426614174000",
       "123e4567e89b12d3a456426614174000"]


class FastPaths(unittest.TestCase):
    def test_structure_is_the_reference_check(self):
        """Whatever fast.parse accepts, the reference accepts too, and the parsed batch is the same."""
        self.assertEqual(fast.parse(json.dumps(BATCH).encode()), BATCH)
        accepted = refused = 0
        for target in ("batch", "event"):
            for field in [*(BATCH if target == "batch" else BATCH["logs"][0]), "unknown"]:
                for value in ODD:
                    batch = copy.deepcopy(BATCH)
                    obj = batch if target == "batch" else batch["logs"][1]
                    obj.pop(field, None) if value is DELETE else obj.update({field: value})
                    parsed = fast.parse(json.dumps(batch).encode())
                    if parsed is None:
                        refused += 1
                        continue
                    accepted += 1
                    self.assertEqual(parsed, batch, (target, field, value))
                    self.assertTrue(checks.structure_ok(batch), (target, field, value))
        self.assertGreater(accepted, 50)
        self.assertGreater(refused, 500)
        for body in (b"", b"{", b"[]", b"null", b'"x"', b"\xff", b"[" * 100_000):
            self.assertIsNone(fast.parse(body))
        for count in (0, 501):
            self.assertIsNone(fast.parse(json.dumps(dict(BATCH, logs=BATCH["logs"][:1] * count)).encode()))

    def test_text_that_is_not_utf8_is_refused(self):
        batch = copy.deepcopy(BATCH)
        batch["logs"][0]["free_text"] = "\ud800"
        self.assertFalse(checks.structure_ok(batch))

    def test_leaves(self):
        """Cutting the canonical array gives the same leaves as hklib, even with text that imitates JSON."""
        vector = json.loads((KIT / "test-vectors/merkle.json").read_bytes())
        self.assertEqual(chain.proofs(hklib.canonical_json(vector["events"]))["leaves"], vector["leaves_hex"])
        rng = random.Random(7)
        pieces = ['},{"action":', '{"action":', '"', "\\", "},{", "}", "{", ",", ":", "[", "]", "\n", "\x00", "é", " ", "😀", "action", " "]
        for size in (1, 2, 3, 50):
            for _ in range(200):
                logs = [{key: "".join(rng.choices(pieces, k=rng.randint(0, 6))) for key in BATCH["logs"][0]} | {"status": rng.randint(0, 599)}
                        for _ in range(size)]
                proof = chain.proofs(hklib.canonical_json(logs))
                leaves = hklib.merkle_leaves(logs)
                self.assertEqual(proof["leaves"], [leaf.hex() for leaf in leaves])
                self.assertEqual(proof["merkle_root"], hklib.merkle_root(leaves))
                self.assertEqual(proof["payload_hash"], hklib.payload_hash(logs))


if __name__ == "__main__":
    unittest.main()
