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


def clean_batch(logs, hmac_key):
    """(rows, number of secrets masked by kind). Each distinct value is hashed once per batch.

    Never cache across batches: that would keep clear IPs and identities in memory.
    """
    if not hmac_key:
        raise ValueError("Missing HK_HMAC_KEY")
    pseudo = {value: hklib.pseudonym(hmac_key, value)
              for value in {event[field] for event in logs for field in (*PERSONAL, "action", "source_node")}}
    masked, counts = {}, Counter()
    for text, times in Counter(event["free_text"] for event in logs).items():
        masked[text], kinds = redact(text)
        for kind, found in kinds.items():
            counts[kind] += found * times
    rows = [{
        "log_id": event["log_id"],
        "timestamp": event["timestamp"],
        "source_type": event["source_type"],
        "event_type": event["event_type"],
        "status": event["status"],
        "src_ip_pseudo": pseudo[event["src_ip"]],
        "dst_ip_pseudo": pseudo[event["dst_ip"]],
        "subject_pseudo": pseudo[event["subject_id"]],
        "actor_pseudo": pseudo[event["actor"]],
        # Preserve grouping without copying arbitrary paths, queries or hostnames.
        "action": pseudo[event["action"]],
        "source_node": pseudo[event["source_node"]],
        "content_masked": masked[event["free_text"]],
    } for event in logs]
    return rows, counts
