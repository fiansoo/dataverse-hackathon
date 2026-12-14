"""GET /forensics/search, GET /audit/access, POST /privacy/erase, GET /privacy/status."""

from datetime import datetime, timezone

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from app import audit, hklib
from app.integrity.router import jury_authorized

from . import access, search

PAGE_MAX = 100           # SUJET.md part 5: "100 résultats au plus par page"
DECRYPTED_PAGE_MAX = 20  # clear personal data is released in small pages only
EXPORT_MAX = 1000        # events per case in EXPORT_WINDOW, looking up a single event excluded
EXPORT_WINDOW = "10 minutes"

router = APIRouter()


def _metrics():
    from app.main import metrics  # late import: main.py imports this module
    return metrics


@router.get("/forensics/search")
async def forensics_search(request: Request):
    refused = access.missing(request)
    if refused:
        return await access.deny(request, refused)
    q = request.query_params.get("q", "").strip()
    clear = access.approvals(request) == 2
    maximum = DECRYPTED_PAGE_MAX if clear else PAGE_MAX
    try:
        limit, offset = access.page(request, maximum)
    except ValueError:
        await access.record(request, "forensic_search", "failed", cause="parameters")
        return JSONResponse({"detail": "invalid limit or page"}, status_code=422)
    if limit > maximum or not q or "*" in q or "%" in q:
        return await access.deny(request, "export")

    async with request.app.state.db.connection() as conn:
        found = await search.find(conn, q, limit, offset)
        if found is not None:
            events, has_more, exact = found
            results = await search.prove(request.app, conn, events, clear) if events else []
    if found is None:  # q may be a clear IP or a name: never echoed nor audited
        await access.record(request, "forensic_search", "failed", cause="query")
        return JSONResponse({"detail": "q must be a log_id, a batch_id, a pseudonymized IP or a hash"}, status_code=422)

    # Audited before anything is returned. The lock makes the export count exact under concurrency.
    exported = 0 if exact else len(results)
    who = access.identity(request)
    async with request.app.state.db.connection() as conn, conn.transaction():
        await audit.lock(conn)
        cur = await conn.execute(
            "SELECT coalesce(sum((details->>'exported')::int), 0) FROM audit_log WHERE case_id = %s "
            f"AND action IN ('forensic_search', 'forensic_decrypt') AND at > now() - interval '{EXPORT_WINDOW}'",
            (who["case_id"],))
        allowed = not exported or (await cur.fetchone())[0] + exported <= EXPORT_MAX
        if allowed:
            await audit.append(conn, "forensic_decrypt" if clear else "forensic_search", "allowed", **who,
                               details={"q": q.lower(), "results": len(results), "exported": exported})
    if not allowed:
        return await access.deny(request, "export", 429)
    _metrics().forensic_access.labels(result="allowed").inc()
    if not results:
        return JSONResponse({"detail": "no result", "query": q, "results": []}, status_code=404)
    # The first result is at the top level (forensic-proof.schema.json); the whole page is in `results`.
    return JSONResponse({"query": q, **results[0], "results": results, "page": offset // limit + 1,
                         "limit": limit, "has_more": has_more}, headers={"Cache-Control": "no-store"})


@router.get("/audit/access")
async def audit_access(request: Request):
    if not access.is_investigator(request):
        return await access.deny(request, "role")
    try:
        limit, offset = access.page(request, 50)
    except ValueError:
        return JSONResponse({"detail": "invalid limit or page"}, status_code=422)
    if limit > PAGE_MAX:
        return await access.deny(request, "export")
    filters = {name: request.query_params[name] for name in ("action", "result", "case_id")
               if name in request.query_params}
    where = " AND ".join(f"{name} = %({name})s" for name in filters) or "true"
    async with request.app.state.db.connection() as conn:
        rows = await search._all(conn, f"SELECT * FROM audit_log WHERE {where} ORDER BY seq DESC "
                                       "LIMIT %(limit)s OFFSET %(offset)s",
                                 filters | {"limit": limit + 1, "offset": offset})
    entries = [row | {"at": row["at"].isoformat()} for row in rows[:limit]]
    return {"entries": entries, "page": offset // limit + 1, "limit": limit, "has_more": len(rows) > limit,
            "chain_valid": request.app.state.verifier.chains["audit"]}


@router.post("/privacy/erase/{subject_id}")
async def privacy_erase(subject_id: str, request: Request):
    """Destroy the subject's key. Archives, their hashes and the custody chain are left untouched."""
    subject = hklib.pseudonym(request.app.state.settings.hmac_key, subject_id)
    if not jury_authorized(request) or access.approvals(request) != 2:
        await access.record(request, "erase", "denied", subject_pseudo=subject)
        _metrics().privacy_erasure.labels(result="failed").inc()
        return JSONResponse({"detail": "jury token and both approvals required"}, status_code=403)
    who = access.identity(request)
    async with request.app.state.db.connection() as conn, conn.transaction():
        # A batch being stored may still use the key, but nobody can open what it seals afterwards.
        cur = await conn.execute(
            "SELECT wrapped_key, destroyed_at FROM subject_keys WHERE subject_pseudo = %s FOR UPDATE", (subject,))
        key = await cur.fetchone()
        details = {"subject_pseudo": subject}
        if key and key[0] is not None:
            erased_at = datetime.now(timezone.utc)
            details |= {"key_reference": hklib.sha256_hex(key[0])[:32], "destroyed_at": erased_at.isoformat()}
            await conn.execute("UPDATE subject_keys SET wrapped_key = NULL, destroyed_at = %s "
                               "WHERE subject_pseudo = %s", (erased_at, subject))
        elif key:
            details |= {"already_erased": True, "destroyed_at": key[1].isoformat()}
        proof = await audit.append(conn, "erase", "success" if key else "failed", **who, details=details)
    _metrics().privacy_erasure.labels(result="success" if key else "failed").inc()
    if not key:
        return JSONResponse({"detail": "unknown subject"}, status_code=404)
    return {"status": "erased", **details, "audit_hash": proof}


@router.get("/privacy/status/{subject_id}")
async def privacy_status(subject_id: str, request: Request):
    """Says only whether an erasure took place: an unknown subject looks like a subject never erased."""
    subject = hklib.pseudonym(request.app.state.settings.hmac_key, subject_id)
    async with request.app.state.db.connection() as conn:
        cur = await conn.execute(
            "SELECT 1 FROM subject_keys WHERE subject_pseudo = %s AND destroyed_at IS NOT NULL", (subject,))
        return {"erased": await cur.fetchone() is not None}
