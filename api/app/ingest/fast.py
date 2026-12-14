"""Parse and validate a batch in one pass of compiled code, about 3 times faster than json.loads + structure_ok.

Only a shortcut: whatever is refused here goes through the reference check (checks.structure_ok),
so the accepted format is defined in one place.
"""

from datetime import datetime
from typing import Annotated, Any, Literal, TypedDict

from pydantic import ConfigDict, Field, TypeAdapter, ValidationError

_STRICT = ConfigDict(strict=True, extra="forbid")
_HEX = "[0-9a-fA-F]"
UUID = Annotated[str, Field(pattern=f"^{_HEX}{{8}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{12}}$")]
# UTC upper-case form only; other valid RFC 3339 forms take the slow path.
UTC = Annotated[str, Field(pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$")]
IP = Annotated[str, Field(min_length=2, max_length=45)]
Name = Annotated[str, Field(min_length=1, max_length=64)]
Person = Annotated[str, Field(min_length=1, max_length=128)]


class Event(TypedDict):
    __pydantic_config__ = _STRICT
    # Alphabetical, like canonical JSON: serialising is faster when the keys are already sorted.
    action: Annotated[str, Field(min_length=1, max_length=512)]
    actor: Person
    dst_ip: IP
    event_type: Literal["normal", "ddos", "brute_force", "sqli", "secret_leak"]
    free_text: Annotated[str, Field(max_length=4096)]
    log_id: UUID
    source_node: Name
    source_type: Literal["http", "ssh", "db"]
    src_ip: IP
    status: Annotated[int, Field(ge=0, le=599)]
    subject_id: Person
    timestamp: UTC


class Batch(TypedDict):
    __pydantic_config__ = _STRICT
    batch_id: UUID
    created_at: UTC
    source_module: Name
    public_key: Annotated[str, Field(min_length=80, max_length=1024, pattern="^[A-Za-z0-9+/]+={0,2}$")]
    payload_hash: Annotated[str, Field(pattern="^[0-9a-f]{64}$")]
    signature: Annotated[str, Field(min_length=80, max_length=256, pattern="^[A-Za-z0-9+/]+={0,2}$")]
    pow_challenge: Annotated[str, Field(min_length=8, max_length=128)]
    pow_nonce: Annotated[int, Field(ge=0)]
    pow_difficulty: Annotated[int, Field(ge=6, le=8, multiple_of=2)]  # 6 or 8; a Literal would let 6.0 through
    logs: Annotated[list[Event], Field(min_length=1, max_length=500)]


_batch = TypeAdapter(Batch)


def parse(body: bytes) -> dict[str, Any] | None:
    """The batch if it is certainly well-formed, else None (meaning: use the reference check)."""
    try:
        batch = _batch.validate_json(body)
        for event in batch["logs"]:
            datetime.fromisoformat(event["timestamp"])  # the pattern accepts a 13th month
        datetime.fromisoformat(batch["created_at"])
    except (ValidationError, ValueError):
        return None
    return batch
