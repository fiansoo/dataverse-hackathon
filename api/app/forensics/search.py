"""Find events, prove that they belong to their signed batch, decrypt them when both approvals are given."""

import asyncio
import base64
import hashlib
import json
import re
from uuid import UUID

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg.rows import dict_row

from app import hklib
from app.integrity.verifier import Unreachable, fetch

_CONTENT = ("source_type", "source_node", "src_ip_pseudo", "dst_ip_pseudo", "subject_pseudo", "actor_pseudo",
            "action", "status", "event_type", "content_masked")


async def _all(conn, query, params):
    async with conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(query, params)
        return await cur.fetchall()


async def _condition(conn, q):
    """(columns to search, value, exact event?), or None if q is not a supported identifier."""
    if re.fullmatch(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", q):
        value = UUID(q)
        if await _all(conn, "SELECT 1 FROM events WHERE log_id = %s LIMIT 1", (value,)):
            return ("log_id",), [value], True
        return ("batch_id",), [value], False
    q = q.lower()
    if re.fullmatch(r"[0-9a-f]{16}", q):
        return ("src_ip_pseudo", "dst_ip_pseudo"), [q], False
    if re.fullmatch(r"[0-9a-f]{64}", q):
        batches = await _all(
            conn, "SELECT batch_id FROM custody WHERE %s IN (payload_hash, merkle_root, current_hash, "
                  "storage#>>'{n1,sha256}', storage#>>'{n2,sha256}')", (q,))
        if batches:
            return ("batch_id",), [row["batch_id"] for row in batches], False
        return ("leaf_hash",), [q], True
    return None


async def find(conn, q, limit, offset):
    """(events, has_more, exact), or None if q is not supported."""
    condition = await _condition(conn, q)
    if condition is None:
        return None
    columns, values, exact = condition
    order = "ORDER BY received_at DESC, batch_id, leaf_index"
    # One plain equality per subquery: with OR or ANY, PostgreSQL scans the table instead of the index.
    searches = [(column, value) for column in columns for value in values]
    parts = " UNION ".join(f"(SELECT * FROM events WHERE {column} = %s {order} LIMIT %s)" for column, _ in searches)
    params = [param for _, value in searches for param in (value, offset + limit + 1)]
    rows = await _all(conn, f"SELECT * FROM ({parts}) AS found {order} LIMIT %s OFFSET %s",
                      (*params, limit + 1, offset))
    return rows[:limit], len(rows) > limit, exact


async def evidence(conn, events):
    """What is needed to prove the events: custody rows, every leaf of their batches, subject keys."""
    ids = list({event["batch_id"] for event in events})
    custody = {row["batch_id"]: row for row in await _all(conn, "SELECT * FROM custody WHERE batch_id = ANY(%s)", (ids,))}
    leaves = {batch_id: [] for batch_id in ids}
    for row in await _all(conn, "SELECT batch_id, leaf_hash FROM events WHERE batch_id = ANY(%s) "
                                "ORDER BY batch_id, leaf_index", (ids,)):
        leaves[row["batch_id"]].append(row["leaf_hash"])
    keys = {row["subject_pseudo"]: row for row in await _all(
        conn, "SELECT subject_pseudo, wrapped_key, destroyed_at FROM subject_keys WHERE subject_pseudo = ANY(%s)",
        (list({event["subject_pseudo"] for event in events}),))}
    return custody, leaves, keys


def _proof(event, leaves, root):
    try:
        siblings = hklib.merkle_proof([bytes.fromhex(leaf) for leaf in leaves], event["leaf_index"])
        valid = hklib.verify_merkle_proof(event["leaf_hash"], siblings, root)
    except (ValueError, IndexError):  # altered or missing rows
        siblings, valid = [], False
    return {"leaf_hash": event["leaf_hash"], "siblings": siblings, "root": root, "valid": valid}


def build(events, custody, leaves, keys, chain_valid, personal):
    """One entry per event, in the format of forensic-proof.schema.json."""
    results = []
    for event in events:
        link = custody[event["batch_id"]]
        erased = keys.get(event["subject_pseudo"], {}).get("destroyed_at") is not None
        content = {name: event[name] for name in _CONTENT} | {"timestamp": event["event_ts"].isoformat()}
        clear = personal.get(event["log_id"])
        status = link["integrity_status"]
        results.append({
            "log": {"log_id": str(event["log_id"]), "decrypted": clear is not None,
                    "content": hklib.canonical_json(content | (clear or {})).decode()},
            "merkle_proof": _proof(event, leaves[event["batch_id"]], link["merkle_root"]),
            "custody": {
                "batch_id": str(event["batch_id"]), "source_module": link["source_module"],
                "received_at": link["received_at"].isoformat(),
                "storage_nodes": [node for node in ("n1", "n2", "n3") if node in link["storage"]],
                "chain_valid": chain_valid, "signature_valid": link["signature_valid"],
                # "erased" never hides a damaged archive.
                "integrity_status": "erased" if erased and status not in ("corrupt", "failed") else status},
        })
    return results


def _archive(clients, link):
    """Archived batch from the first node holding the exact bytes recorded in custody."""
    for node in ("n1", "n2", "n3"):
        copy = link["storage"].get(node)
        if copy:
            try:
                data, digest = fetch(clients[node], copy["key"], copy.get("version_id"))
            except Unreachable:
                continue
            if data is not None and digest == copy["sha256"]:
                return json.loads(data)
    return None


def decrypt(clients, master_key, events, custody, keys):
    """{log_id: personal fields}. Events of erased subjects are simply absent: their key is gone."""
    master = AESGCM(hashlib.sha256(master_key.encode()).digest())
    wanted = {event["log_id"] for event in events}
    clear = {}
    for batch_id in {event["batch_id"] for event in events}:
        archive = _archive(clients, custody[batch_id])
        for log in archive["logs"] if archive else ():
            subject = log["subject_pseudo"]
            wrapped = keys.get(subject, {}).get("wrapped_key")
            if UUID(log["log_id"]) not in wanted or wrapped is None or log["personal_encrypted"] is None:
                continue
            # Same formats as app/storage/crypto.py.
            key = AESGCM(master.decrypt(wrapped[:12], wrapped[12:], subject.encode()))
            sealed = base64.b64decode(log["personal_encrypted"])
            aad = hklib.canonical_json([archive["batch_id"], log["log_id"], subject])
            clear[UUID(log["log_id"])] = json.loads(key.decrypt(sealed[:12], sealed[12:], aad))
    return clear


async def prove(app, conn, events, with_personal):
    custody, leaves, keys = await evidence(conn, events)
    personal = {}
    if with_personal:
        personal = await asyncio.to_thread(
            decrypt, app.state.minio, app.state.settings.master_key, events, custody, keys)
    return await asyncio.to_thread(
        build, events, custody, leaves, keys, bool(app.state.verifier.chains["custody"]), personal)
