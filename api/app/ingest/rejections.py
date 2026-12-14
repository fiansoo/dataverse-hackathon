"""One row per refused batch in `rejections`. Never the batch content."""

import logging

from app import hklib

_log = logging.getLogger("hk.ingest")


def sender_pseudo(hmac_key: str, source_module: str, ip: str) -> str:
    return hklib.pseudonym(hmac_key, f"{source_module}|{ip}")


async def record_rejection(db, batch_id: str | None, cause: str, code: int, sender: str) -> None:
    # ponytail: one INSERT per refusal; queue + executemany if the DDoS test makes it a bottleneck.
    try:
        async with db.connection() as conn:
            await conn.execute(
                "INSERT INTO rejections (batch_id, sender_pseudo, cause, http_code) VALUES (%s, %s, %s, %s)",
                (batch_id, sender, cause, code))
    except Exception as exc:  # noqa: BLE001 - the refusal still stands; log the error type only
        _log.warning("rejection row not written: %s", type(exc).__name__)
