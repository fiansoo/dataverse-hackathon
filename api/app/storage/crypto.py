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


async def subject_keys(conn, master, subjects):
    """{subject: cipher, or None if the key was destroyed}. One query once every subject is known.

    No row lock: if an erasure commits meanwhile, what is sealed here can no longer be opened by anyone.
    """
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
    # Never recreate a destroyed key.
    return {s: None if w is None else AESGCM(master.decrypt(w[:12], w[12:], s.encode()))
            for s, w in wrapped.items()}


async def open_keys(conn, rows, master_key):
    if not master_key:
        raise ValueError("Missing HK_MASTER_KEY")
    master = AESGCM(hashlib.sha256(master_key.encode()).digest())
    return await subject_keys(conn, master, list({row["subject_pseudo"] for row in rows}))


def archive(batch, rows, keys):
    """The batch as archived. Adds the encrypted personal data to the rows, which are already written."""
    personal = split(hklib.canonical_json([{k: event[k] for k in PERSONAL} for event in batch["logs"]]))
    for data, row in zip(personal, rows, strict=True):
        subject = row["subject_pseudo"]
        cipher = keys[subject]
        encrypted = None
        if cipher is not None:
            # Canonical JSON already: two UUIDs and a hexadecimal pseudonym need no escaping.
            aad = f'["{batch["batch_id"]}","{row["log_id"]}","{subject}"]'.encode()
            encrypted = base64.b64encode(seal(cipher, data, aad)).decode("ascii")
        row["personal_encrypted"] = encrypted
    # Preserve the public evidence needed to verify the signature over the
    # original payload hash without retaining the received plaintext logs.
    return {
        "batch_id": batch["batch_id"],
        "public_key": batch["public_key"],
        "signature": batch["signature"],
        "logs": rows,
    }
