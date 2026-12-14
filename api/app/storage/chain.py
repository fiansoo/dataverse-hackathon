import hashlib

from .. import hklib


def split(array):
    """Canonical JSON of each object, cut out of the canonical JSON of the whole array.

    For flat objects with the same keys. A quote inside a string is always escaped,
    so `},{"first_key":` can only be a boundary between two objects.
    """
    start = array[1:array.index(b":") + 1]
    first, *rest = array[1:-1].split(b"}," + start)
    parts = [first, *(start + part for part in rest)]
    return [part + b"}" for part in parts[:-1]] + parts[-1:]


def proofs(logs):
    # Ingestion keeps the canonical bytes it checked against payload_hash.
    canonical = getattr(logs, "canonical", None) or hklib.canonical_json(logs)
    leaves = [hashlib.sha256(event).digest() for event in split(canonical)]
    return {
        "leaves": [leaf.hex() for leaf in leaves],
        "merkle_root": hklib.merkle_root(leaves),
        "payload_hash": hklib.sha256_hex(canonical),
    }
