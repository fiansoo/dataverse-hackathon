"""AES-GCM format: 12-byte nonce followed by ciphertext and tag."""
import base64
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .. import hklib
from .clean import PERSONAL


def seal(cipher, data, aad):
    nonce = os.urandom(12)
    return nonce + cipher.encrypt(nonce, data, aad)


async def subject_key(conn, master, subject):
    aad = subject.encode()
    candidate = AESGCM.generate_key(bit_length=256)
    await conn.execute(
        "INSERT INTO subject_keys(subject_pseudo, wrapped_key) VALUES (%s,%s) "
        "ON CONFLICT (subject_pseudo) DO NOTHING",
        (subject, seal(master, candidate, aad)),
    )
    cursor = await conn.execute(
        "SELECT wrapped_key FROM subject_keys WHERE subject_pseudo=%s FOR SHARE", (subject,)
    )
    wrapped, = await cursor.fetchone()
    if wrapped is None:  # Never recreate a destroyed key.
        return None
    return AESGCM(master.decrypt(wrapped[:12], wrapped[12:], aad))


async def subject_keys(conn, master, subjects):
    """Lock existing keys in one query, then create and lock only missing keys."""
    subjects = sorted(subjects)
    cursor = await conn.execute(
        "SELECT subject_pseudo, wrapped_key FROM subject_keys "
        "WHERE subject_pseudo = ANY(%s::text[]) ORDER BY subject_pseudo FOR SHARE", (subjects,)
    )
    wrapped = dict(await cursor.fetchall())
    missing = [subject for subject in subjects if subject not in wrapped]
    if missing:
        candidates = [seal(master, AESGCM.generate_key(bit_length=256), subject.encode())
                      for subject in missing]
        await conn.execute(
            "INSERT INTO subject_keys(subject_pseudo, wrapped_key) "
            "SELECT subject, key FROM unnest(%s::text[], %s::bytea[]) AS entries(subject, key) "
            "ORDER BY subject ON CONFLICT (subject_pseudo) DO NOTHING", (missing, candidates),
        )
        cursor = await conn.execute(
            "SELECT subject_pseudo, wrapped_key FROM subject_keys "
            "WHERE subject_pseudo = ANY(%s::text[]) ORDER BY subject_pseudo FOR SHARE", (missing,)
        )
        wrapped.update(await cursor.fetchall())
    return {subject: (None if wrapped[subject] is None else AESGCM(
        master.decrypt(wrapped[subject][:12], wrapped[subject][12:], subject.encode())
    )) for subject in subjects}


async def archive(conn, batch, rows, master_key):
    if not master_key:
        raise ValueError("Missing HK_MASTER_KEY")
    master = AESGCM(hashlib.sha256(master_key.encode()).digest())
    keys = await subject_keys(conn, master, {row["subject_pseudo"] for row in rows})
    logs = []
    for event, row in zip(batch["logs"], rows, strict=True):
        subject = row["subject_pseudo"]
        cipher = keys[subject]
        encrypted = None
        if cipher is not None:
            aad = hklib.canonical_json([batch["batch_id"], row["log_id"], subject])
            data = hklib.canonical_json({k: event[k] for k in PERSONAL})
            encrypted = base64.b64encode(seal(cipher, data, aad)).decode("ascii")
        logs.append(dict(row, personal_encrypted=encrypted))
    # Preserve the public evidence needed to verify the signature over the
    # original payload hash without retaining the received plaintext logs.
    return {
        "batch_id": batch["batch_id"],
        "public_key": batch["public_key"],
        "signature": batch["signature"],
        "logs": logs,
    }
