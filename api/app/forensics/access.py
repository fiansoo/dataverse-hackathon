"""Who is asking, on which case and why. Every refusal is audited, without clear personal data."""

import hmac
import re

from fastapi import Request
from fastapi.responses import JSONResponse

from app import audit, hklib
from app.storage import clean

_CASE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./-]{0,63}")
_IP = re.compile(r"\d{1,3}(\.\d{1,3}){3}")
# IPs, e-mails, account and subject names, phone numbers: anything with a digit or an @.
_PERSONAL = re.compile(r"\S*[\d@]\S*")


def header(request: Request, name: str) -> str:
    raw = request.headers.get(name, "")
    try:
        raw = raw.encode("latin-1").decode("utf-8")  # headers arrive as latin-1
    except UnicodeError:
        pass
    return raw.strip()


def approvals(request: Request) -> int:
    """Number of valid approvals; -1 if none was sent."""
    settings = request.app.state.settings
    sent = [header(request, "X-HK-Approval-A"), header(request, "X-HK-Approval-B")]
    if not any(sent):
        return -1
    return sum(bool(expected) and hmac.compare_digest(value.encode(), expected.encode())
               for value, expected in zip(sent, (settings.approval_a, settings.approval_b)))


def identity(request: Request) -> dict:
    """Role, case and reason as they may be written to the audit log."""
    case, reason = header(request, "X-HK-Case-ID"), header(request, "X-HK-Reason")
    if case and (not _CASE.fullmatch(case) or _IP.fullmatch(case)):
        case = "pseudo:" + hklib.pseudonym(request.app.state.settings.hmac_key, case)
    markers, kinds = clean.redact(reason)
    return {"role": "investigator" if is_investigator(request) else None, "case_id": case or None,
            "reason": (markers if kinds else _PERSONAL.sub("[MASKED]", reason))[:300] or None}


def is_investigator(request: Request) -> bool:
    return header(request, "X-HK-Role") == "investigator"


def missing(request: Request) -> str | None:
    """First failed requirement, named like the hk_forensic_denials_total reasons."""
    if not is_investigator(request):
        return "role"
    if not header(request, "X-HK-Case-ID"):
        return "case"
    if not 20 <= len(header(request, "X-HK-Reason")) <= 300:
        return "reason"
    if approvals(request) in (0, 1):
        return "approval"
    return None


async def record(request: Request, action: str, result: str, **details) -> str:
    async with request.app.state.db.connection() as conn, conn.transaction():
        return await audit.append(conn, action, result, **identity(request), details=details)


async def deny(request: Request, reason: str, code: int = 403) -> JSONResponse:
    from app.main import metrics
    await record(request, "export" if reason == "export" else "forensic_denied", "denied",
                 route=request.scope["route"].path, cause=reason)
    metrics.forensic_access.labels(result="denied").inc()
    metrics.forensic_denials.labels(reason=reason).inc()
    return JSONResponse({"detail": "access denied", "reason": reason}, status_code=code)


def page(request: Request, default: int) -> tuple[int, int]:
    """(limit, offset) from ?limit= and ?page=. Raises ValueError."""
    limit, number = int(request.query_params.get("limit", default)), int(request.query_params.get("page", 1))
    if limit < 1 or not 1 <= number <= 1_000_000:
        raise ValueError
    return limit, (number - 1) * limit
