"""AES-GCM format: 12-byte nonce followed by ciphertext and tag."""
import base64
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .. import hklib
from .chain import split
from .clean import PERSONAL


def seal(cipher, data, aad):
    nonce = os.urandom(12)
    return nonce + cipher.encrypt(nonce, data, aad)


async def _load(conn, subjects):
    cursor = await conn.execute(
        "SELECT subject_pseudo, wrapped_key FROM subject_keys WHERE subject_pseudo = ANY(%s)", (subjects,)
    )
    return dict(await cursor.fetchall())


def _master(master_key):
    if not master_key:
        raise ValueError("Missing HK_MASTER_KEY")
    return AESGCM(hashlib.sha256(master_key.encode()).digest())


async def subject_keys(conn, master_key, subjects):
    """{subject: wrapped key, or None if it was destroyed}. One query once every subject is known.

    No row lock: if an erasure commits meanwhile, what is sealed here can no longer be opened by anyone.
    """
    master = _master(master_key)
    wrapped = await _load(conn, subjects)
    # Sorted, so that concurrent batches insert in the same order and cannot deadlock.
    missing = sorted(set(subjects) - wrapped.keys())
    if missing:
        candidates = [seal(master, AESGCM.generate_key(bit_length=256), s.encode()) for s in missing]
        await conn.execute(
            "INSERT INTO subject_keys(subject_pseudo, wrapped_key) "
            "SELECT * FROM unnest(%s::text[], %s::bytea[]) ON CONFLICT (subject_pseudo) DO NOTHING",
            (missing, candidates),
        )
        # Read back: another batch may have created some of these keys first.
        wrapped |= await _load(conn, missing)
    return wrapped


def unwrap(wrapped, master_key):
    """{subject: cipher, or None if the key was destroyed}. Never recreate a destroyed key."""
    master = _master(master_key)
    return {s: None if w is None else AESGCM(master.decrypt(w[:12], w[12:], s.encode()))
            for s, w in wrapped.items()}


def personal(logs):
    """The personal data of each event, as canonical JSON."""
    return split(hklib.canonical_json([{k: event[k] for k in PERSONAL} for event in logs]))


def encrypt(batch_id, personal, rows, keys):
    """The rows with their encrypted personal data (None if the subject was erased)."""
    for data, row in zip(personal, rows, strict=True):
        subject = row["subject_pseudo"]
        cipher = keys[subject]
        encrypted = None
        if cipher is not None:
            # Canonical JSON already: two UUIDs and a hexadecimal pseudonym need no escaping.
            aad = f'["{batch_id}","{row["log_id"]}","{subject}"]'.encode()
            encrypted = base64.b64encode(seal(cipher, data, aad)).decode("ascii")
        row["personal_encrypted"] = encrypted
    return rows
