"""POST /ingest/batch against the sample corpus, fresh generator batches and the 7-check order.

    python -m pytest api/tests -q
"""

import copy
import importlib.util
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import app.main  # noqa: E402,F401  - declares the metrics
from app.ingest import router as ingest_router  # noqa: E402
from app.ingest import state  # noqa: E402


def _kit() -> Path:
    for parent in Path(__file__).resolve().parents:
        for candidate in parent.glob("*/KIT"):
            return candidate
    pytest.skip("KIT introuvable")


KIT = _kit()
DEV_FINGERPRINT = "d1c90cffe462bc92086e78e181b40a7f3b83435ce1d95ac2df8ce6ba4149adba"
FIXTURE_TIME = datetime(2026, 1, 15, 10, 0, 30, tzinfo=timezone.utc)

_spec = importlib.util.spec_from_file_location("hkgen", KIT / "generator-dev" / "hk2026_generator.py")
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)


class FakeDB:
    """Records rejection rows; custody is always empty."""

    def __init__(self):
        self.rejections = []

    def connection(self, **_):
        db = self

        class Conn:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def execute(self, sql, params=()):
                if sql.startswith("INSERT INTO rejections"):
                    db.rejections.append(params)

                class Cur:
                    async def fetchall(self):
                        return []

                    async def fetchone(self):
                        return None
                return Cur()
        return Conn()


@pytest.fixture
def api(monkeypatch):
    app = FastAPI()
    app.include_router(ingest_router.router)
    app.state.settings = SimpleNamespace(generator_key_fingerprint=DEV_FINGERPRINT, hmac_key="test-hmac")
    app.state.db = FakeDB()
    monkeypatch.setattr(ingest_router, "_replay", None)

    async def stored(batch):  # storage has its own tests, with a real database
        return None
    monkeypatch.setattr(ingest_router, "storage", SimpleNamespace(store_batch=stored))
    monkeypatch.setattr(ingest_router, "pow_window", state.PowWindow())
    client = TestClient(app)
    client.db = app.state.db
    return client


def post(api, batch):
    return api.post("/ingest/batch", content=json.dumps(batch)).status_code


def corpus(name):
    return json.loads((KIT / "sample-corpus" / name).read_text(encoding="utf-8"))


def fresh(seed=1, count=10, key=None, created_at=None):
    key = key or gen.derive_dev_private_key()
    return gen.generate_batch(seed=seed, count=count, scenario="mixed", difficulty=6, private_key=key,
                              created_at=created_at or datetime.now(timezone.utc))


def test_sample_corpus(api, monkeypatch):
    monkeypatch.setattr(ingest_router, "clock", lambda: FIXTURE_TIME)
    expected = {"accepted": 202, "accepted_and_classified": 202, "accepted_after_redaction": 202,
                "accepted_once": 202}
    for case in json.loads((KIT / "sample-corpus" / "manifest.json").read_text())["cases"]:
        want = case.get("expected_http") or expected[case["expected"]]
        assert post(api, corpus(case["file"])) == want, case["file"]
    assert {row[2] for row in api.db.rejections} == {"signature", "replay", "pow", "clock"}
    for batch_id, sender, cause, code in api.db.rejections:
        assert len(sender) == 16 and "hk2026" not in sender  # pseudonym only


def test_generator_batches_accepted(api):
    for seed in range(5):
        assert post(api, fresh(seed=seed, count=500)) == 202
    assert not api.db.rejections


def test_other_key_refused_403(api):
    assert post(api, fresh(key=ec.generate_private_key(ec.SECP256R1()))) == 403
    assert api.db.rejections[-1][2:] == ("key", 403)


def test_replay_and_clock(api):
    batch = fresh()
    assert post(api, batch) == 202
    assert post(api, batch) == 409
    for skew in (timedelta(minutes=5), timedelta(minutes=-5)):
        assert post(api, fresh(seed=7, created_at=datetime.now(timezone.utc) + skew)) == 422


def test_first_failed_check_wins(api):
    base = fresh()
    # tampered logs + other key + stale: hash (3) comes before key (4) and clock (6)
    b = fresh(key=ec.generate_private_key(ec.SECP256R1()), created_at=datetime(2020, 1, 1, tzinfo=timezone.utc))
    b["logs"][0]["action"] = "tampered"
    assert post(api, b) == 422 and api.db.rejections[-1][2] == "hash"
    # bad PoW (2) beats everything after it
    b = copy.deepcopy(b)
    b["pow_nonce"] = next(n for n in range(1000) if not gen.verify_pow(b["pow_challenge"], b["payload_hash"], n, 1))
    assert post(api, b) == 429
    # bad structure (1) beats PoW
    b["pow_difficulty"] = 7
    assert post(api, b) == 422 and api.db.rejections[-1][2] == "structure"
    assert post(api, base) == 202


@pytest.mark.parametrize("mutate", [
    lambda b: b.pop("signature"),
    lambda b: b.update(extra=1),
    lambda b: b.update(logs=[]),
    lambda b: b.update(logs=b["logs"] * 51),          # 510 events
    lambda b: b.update(batch_id="not-a-uuid"),
    lambda b: b.update(created_at="2026-01-15 10:00"),
    lambda b: b.update(pow_nonce=-1),
    lambda b: b.update(pow_nonce=True),
    lambda b: b.update(payload_hash=b["payload_hash"].upper()),
    lambda b: b.update(payload_hash=b["payload_hash"] + "\n"),
    lambda b: b["logs"][0].update(status=600),
    lambda b: b["logs"][0].update(event_type="other"),
    lambda b: b["logs"][0].pop("free_text"),
    lambda b: b["logs"][0].update(src_ip="1"),
])
def test_structure_422(api, mutate):
    b = fresh()
    mutate(b)
    assert post(api, b) == 422 and api.db.rejections[-1][2] == "structure"


def test_not_json_422(api):
    assert api.post("/ingest/batch", content=b"{nope").status_code == 422


def test_pow_window_switches_to_8_bits():
    now = [0.0]
    w = state.PowWindow(clock=lambda: now[0])
    w.add(20_000)
    assert w.required_bits() == 6
    w.add(1)
    assert w.required_bits() == 8
    now[0] = 1.0  # window slid past both entries
    assert w.count() == 0 and w.required_bits() == 6


def test_pow_vectors_with_server_bits():
    from app import hklib
    v = json.loads((KIT / "test-vectors" / "pow.json").read_text())
    assert hklib.pow_ok(v["challenge"], v["payload_hash"], v["valid_6_bits"]["nonce"], 6)
    assert not hklib.pow_ok(v["challenge"], v["payload_hash"], v["valid_6_bits"]["nonce"], 8)
    assert hklib.pow_ok(v["challenge"], v["payload_hash"], v["valid_8_bits"]["nonce"], 8)
    assert not hklib.pow_ok(v["challenge"], v["payload_hash"], v["invalid_6_bits"]["nonce"], 6)
