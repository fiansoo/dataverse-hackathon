"""The 7 checks of SUJET.md partie 2. Each takes the context and returns None (ok) or (cause, http_code).
Causes are the hk_rejections_total labels: structure pow hash key signature clock replay."""

from __future__ import annotations

import binascii
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from app import hklib

from .state import PowWindow, ReplayStore
from .timing import Timer

FRESHNESS_S = 120


@dataclass
class Ctx:
    batch: Any                  # parsed JSON body (a dict once check 1 passed)
    now: datetime               # server clock, aware UTC
    trusted_fingerprint: str    # HK_GENERATOR_KEY_FINGERPRINT
    pow_window: PowWindow
    replay: ReplayStore
    timer: Timer = field(default_factory=Timer)
    structure_ok: bool = False  # already validated while parsing (fast.parse)


# --- check 1: structure (mirror of contracts/batch.schema.json + event.schema.json) ----------

_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_DATETIME = re.compile(r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})")
_B64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_HEX64 = re.compile(r"[0-9a-f]{64}")


def parse_datetime(value: str) -> datetime | None:
    """RFC 3339 date-time (offset mandatory) -> aware datetime, else None."""
    if not _DATETIME.fullmatch(value):
        return None
    try:
        return datetime.fromisoformat(value.upper().replace("Z", "+00:00"))
    except ValueError:
        return None


def _str(min_len: int = 0, max_len: int | None = None, pattern: re.Pattern | None = None, fmt: str | None = None):
    def ok(v: Any) -> bool:
        if not isinstance(v, str) or len(v) < min_len or (max_len is not None and len(v) > max_len):
            return False
        if pattern is not None and not pattern.fullmatch(v):
            return False
        if not v.isascii() and any("\ud800" <= c <= "\udfff" for c in v):
            return False  # not encodable in UTF-8, so it has no canonical form
        if fmt == "uuid":
            return bool(_UUID.fullmatch(v))
        if fmt == "date-time":
            return parse_datetime(v) is not None
        return True
    return ok


def _int(minimum: int | None = None, maximum: int | None = None, enum: tuple[int, ...] | None = None):
    def ok(v: Any) -> bool:
        # bool is an int in Python but not in JSON Schema.
        # ponytail: integral floats (5.0) are refused although JSON Schema would accept them.
        if not isinstance(v, int) or isinstance(v, bool):
            return False
        if enum is not None and v not in enum:
            return False
        return (minimum is None or v >= minimum) and (maximum is None or v <= maximum)
    return ok


def _enum(*values: str):
    return lambda v: isinstance(v, str) and v in values


EVENT_FIELDS = {
    "log_id": _str(fmt="uuid"),
    "timestamp": _str(fmt="date-time"),
    "source_type": _enum("http", "ssh", "db"),
    "source_node": _str(1, 64),
    "src_ip": _str(2, 45),
    "dst_ip": _str(2, 45),
    "subject_id": _str(1, 128),
    "actor": _str(1, 128),
    "action": _str(1, 512),
    "status": _int(0, 599),
    "free_text": _str(0, 4096),
    "event_type": _enum("normal", "ddos", "brute_force", "sqli", "secret_leak"),
}

BATCH_FIELDS = {
    "batch_id": _str(fmt="uuid"),
    "created_at": _str(fmt="date-time"),
    "source_module": _str(1, 64),
    "public_key": _str(80, 1024, _B64),
    "payload_hash": _str(pattern=_HEX64),
    "signature": _str(80, 256, _B64),
    "pow_challenge": _str(8, 128),
    "pow_nonce": _int(minimum=0),
    "pow_difficulty": _int(enum=(6, 8)),
}


def _object_ok(obj: Any, fields: dict) -> bool:
    # additionalProperties: false + every property required
    return isinstance(obj, dict) and obj.keys() == fields.keys() and all(f(obj[k]) for k, f in fields.items())


def structure_ok(batch: Any) -> bool:
    if not isinstance(batch, dict) or batch.keys() != BATCH_FIELDS.keys() | {"logs"}:
        return False
    if not all(f(batch[k]) for k, f in BATCH_FIELDS.items()):
        return False
    logs = batch["logs"]
    return isinstance(logs, list) and 1 <= len(logs) <= 500 and all(_object_ok(e, EVENT_FIELDS) for e in logs)


def check_structure(ctx: Ctx):
    if not ctx.structure_ok and not structure_ok(ctx.batch):
        return "structure", 422
    # Counted only once the batch is well-formed: we need its event count.
    ctx.pow_window.add(len(ctx.batch["logs"]))
    return None


# --- checks 2 to 7 ------------------------------------------------------------------------------

def check_pow(ctx: Ctx):
    b = ctx.batch
    # Required bits come from the server window, never from b["pow_difficulty"].
    ok = hklib.pow_ok(b["pow_challenge"], b["payload_hash"], b["pow_nonce"], ctx.pow_window.required_bits())
    from . import metrics
    metrics.pow_result(ok)
    return None if ok else ("pow", 429)


class Logs(list):
    """The received events, with their canonical bytes so that storage need not serialise them again."""
    canonical: bytes


def check_hash(ctx: Ctx):
    logs = Logs(ctx.batch["logs"])
    logs.canonical = hklib.canonical_json(logs)
    if hklib.sha256_hex(logs.canonical) != ctx.batch["payload_hash"]:
        return "hash", 422
    ctx.batch["logs"] = logs
    return None


def check_key(ctx: Ctx):
    # The envelope key is not an authority: only the env fingerprint counts.
    try:
        fingerprint = hklib.key_fingerprint(ctx.batch["public_key"])
    except (binascii.Error, ValueError):
        return "key", 403
    if not ctx.trusted_fingerprint or fingerprint != ctx.trusted_fingerprint:
        return "key", 403
    return None


def check_signature(ctx: Ctx):
    try:
        key = hklib.load_public_key(ctx.batch["public_key"])
    except (binascii.Error, ValueError):
        return "signature", 403
    return None if hklib.verify_signature(key, ctx.batch["logs"], ctx.batch["signature"]) else ("signature", 403)


def check_freshness(ctx: Ctx):
    created = parse_datetime(ctx.batch["created_at"])
    if created is None or abs((ctx.now - created).total_seconds()) > FRESHNESS_S:
        return "clock", 422
    return None


async def check_replay(ctx: Ctx):
    # claim() reserves the id; the router releases it if storage fails.
    return None if await ctx.replay.claim(ctx.batch["batch_id"].lower()) else ("replay", 409)
