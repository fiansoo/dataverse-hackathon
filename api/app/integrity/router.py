"""GET /integrity/status and POST /integrity/verify."""

import hmac

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from .verifier import Unreachable

router = APIRouter()


def jury_authorized(request: Request) -> bool:
    token = request.app.state.settings.jury_token
    sent = request.headers.get("authorization", "")
    return bool(token) and hmac.compare_digest(sent.encode(), f"Bearer {token}".encode())


async def _report(app) -> dict:
    async with app.state.db.connection() as conn:
        cur = await conn.execute("SELECT status, count(*) FROM integrity_incidents GROUP BY status")
        counts = dict(await cur.fetchall())
        cur = await conn.execute(
            "SELECT id, batch_id::text, node, status, detected_at, resolved_at "
            "FROM integrity_incidents ORDER BY id DESC LIMIT 10")
        recent = [{"id": i, "batch_id": batch_id, "node": node, "status": status,
                   "detected_at": detected.isoformat(), "resolved_at": resolved and resolved.isoformat()}
                  for i, batch_id, node, status, detected, resolved in await cur.fetchall()]
    verifier = app.state.verifier
    return {"last_verification": verifier.last, "chains_valid": verifier.chains,
            "incidents": {"total": sum(counts.values()), "open": counts.get("open", 0)},
            "restorations": counts.get("restored", 0), "recent_incidents": recent}


@router.get("/integrity/status")
async def integrity_status(request: Request):
    return await _report(request.app)


@router.post("/integrity/verify")
async def integrity_verify(request: Request):
    if not jury_authorized(request):
        return JSONResponse({"detail": "jury token required"}, status_code=403)
    try:
        await request.app.state.verifier.run_once()
    except Unreachable:
        return JSONResponse({"detail": "N1 unavailable"}, status_code=503)
    return await _report(request.app)
