"""Storage (Person B). Contract with ingestion: store_batch(batch).

Called once per batch after the 7 checks pass, with the batch dict AS RECEIVED.
Must return only after the durable write to Hot. Raising = batch not accepted.
"""


async def store_batch(batch: dict) -> None:
    # Stub until Person B lands the real implementation.
    return None
