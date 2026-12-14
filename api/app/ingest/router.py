"""POST /ingest/batch: read body, run the pipeline, map the result to a status code."""

import json
import logging
import time
from datetime import datetime, timezone

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from app import storage

from . import fast, metrics, pipeline
from .checks import Ctx
from .rejections import record_rejection, sender_pseudo
from .state import PowWindow, ReplayStore
from .timing import Timer

router = APIRouter()
_log = logging.getLogger("hk.ingest")
pow_window = PowWindow()
_replay: ReplayStore | None = None


def clock() -> datetime:
    return datetime.now(timezone.utc)


def _replay_store(app) -> ReplayStore:
    global _replay
    if _replay is None:
        _replay = ReplayStore(getattr(app.state, "db", None))
    return _replay


@router.post("/ingest/batch")
async def ingest_batch(request: Request):
    metrics.wire_pow_window(pow_window)
    settings = request.app.state.settings
    timer = Timer()
    with timer.stage("read"):
        body = await request.body()
    received = time.perf_counter()  # "réception complète du lot"
    with timer.stage("parse"):
        batch = fast.parse(body)
        well_formed = batch is not None
        if not well_formed:
            try:
                batch = json.loads(body)
            except (ValueError, RecursionError):
                batch = None
    n_events = len(batch["logs"]) if isinstance(batch, dict) and isinstance(batch.get("logs"), list) else 0
    metrics.logs_received(n_events)

    ctx = Ctx(batch=batch, now=clock(), trusted_fingerprint=settings.generator_key_fingerprint,
              pow_window=pow_window, replay=_replay_store(request.app), timer=timer, structure_ok=well_formed)
    failure = await pipeline.run(ctx)

    if failure is not None:
        cause, code = failure
        metrics.rejected(cause)
        fields = batch if isinstance(batch, dict) else {}
        batch_id = fields.get("batch_id") if isinstance(fields.get("batch_id"), str) else None
        source = fields.get("source_module") if isinstance(fields.get("source_module"), str) else ""
        ip = request.client.host if request.client else ""
        with timer.stage("reject"):
            await record_rejection(request.app.state.db, batch_id[:64] if batch_id else None, cause, code,
                                   sender_pseudo(settings.hmac_key, source, ip))
        timer.report()
        return JSONResponse({"status": "rejected", "cause": cause}, status_code=code)

    try:
        with timer.stage("store"):
            await storage.store_batch(batch)
    except Exception as exc:  # noqa: BLE001 - storage down: not accepted, sender may retry
        ctx.replay.release(batch["batch_id"].lower())
        _log.error("store_batch failed: %s", type(exc).__name__)
        return JSONResponse({"status": "error", "detail": "storage unavailable"}, status_code=503)

    metrics.accepted(n_events, time.perf_counter() - received)
    timer.report()
    return JSONResponse({"status": "accepted", "batch_id": batch["batch_id"]}, status_code=202)
