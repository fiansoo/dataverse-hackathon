"""Project untrusted events onto the fields needed for security searches."""
import re
from collections import Counter

from .. import hklib

PERSONAL = ("src_ip", "dst_ip", "subject_id", "actor")
# Keep only markers. Unrecognized text can also contain credentials or PII.
_SECRET = re.compile(
    r"""(?ix)\b(?:
    (?P<token>bearer\s+|(?:access[_-]?|refresh[_-]?)?token["']?\s*[:=])
    |(?P<password>(?:password|passwd|pwd)["']?\s*[:=])
    |(?P<cookie>(?:cookie["']?\s*[:=]\s*[\w.-]+\s*=|(?:cookie|session(?:[_-]?id)?)["']?\s*[:=]))
    |(?P<key>begin\s+(?:\w+\s+)*private\s+key|(?:x[-_])?api[-_ ]?key["']?\s*[:=])
    )"""
)


def redact(text):
    kinds = [match.lastgroup for match in _SECRET.finditer(text)]
    return " ".join(f"[SECRET:{kind}]" for kind in kinds), Counter(kinds)


def clean_event(event, hmac_key, pseudonyms=None):
    if not hmac_key:
        raise ValueError("Missing HK_HMAC_KEY")
    masked, counts = redact(event["free_text"])
    # A batch-local cache avoids repeated HMACs; identifiers are never retained
    # beyond the current batch or shared across requests.
    if pseudonyms is None:
        pseudonyms = {}

    def pseudonym(value):
        if value not in pseudonyms:
            pseudonyms[value] = hklib.pseudonym(hmac_key, value)
        return pseudonyms[value]

    row = {k: event[k] for k in ("log_id", "timestamp", "source_type", "event_type", "status")}
    for field in PERSONAL:
        column = "subject" if field == "subject_id" else field
        row[column + "_pseudo"] = pseudonym(event[field])
    # Preserve grouping without copying arbitrary paths, queries or hostnames.
    for field in ("action", "source_node"):
        row[field] = pseudonym(event[field])
    row["content_masked"] = masked
    return row, counts
