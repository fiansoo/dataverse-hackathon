"""The computation for one batch, in two steps around the key lookup.

It runs in its own process (see background.start), so that the API process is free to receive
batches: one Python process cannot do both at 15,000 events/s. No database and no metrics here.
"""
from pydantic_core import from_json

from . import chain, clean, crypto, hot, outbox

_waiting = {}  # {batch_id: what the second step needs}
LIMIT = 16     # more than the batches being written at once; only drops batches that failed in between


def events(batch_id, canonical, hmac_key):
    """(COPY text, proof without its leaves, subjects, masked secrets) of the received events."""
    logs = from_json(canonical)
    proof = chain.proofs(canonical)
    rows, counts = clean.clean_batch(logs, hmac_key)
    text = hot.copy_text(batch_id, rows, proof["leaves"])
    _waiting[batch_id] = crypto.personal(logs), rows, proof
    if len(_waiting) > LIMIT:
        del _waiting[next(iter(_waiting))]
    return text, dict(proof, leaves=None), list({row["subject_pseudo"] for row in rows}), counts


def archive(batch_id, public_key, signature, wrapped, master_key):
    """(body, manifest, digest) of the encrypted archive."""
    personal, rows, proof = _waiting.pop(batch_id)
    keys = crypto.unwrap(wrapped, master_key)
    return outbox.pack(batch_id, {
        # Preserve the public evidence needed to verify the signature over the
        # original payload hash without retaining the received plaintext logs.
        "batch_id": batch_id,
        "public_key": public_key,
        "signature": signature,
        "logs": crypto.encrypt(batch_id, personal, rows, keys),
    }, proof)
