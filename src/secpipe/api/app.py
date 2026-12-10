"""FastAPI application.

Run locally:
    SECURITY_DATABASE_URL=... API_KEYS=me:<32+ random chars> \
        uvicorn --factory secpipe.api.app:create_app --reload
Interactive docs: http://localhost:8000/docs
"""

# No `from __future__ import annotations` here: FastAPI must evaluate the
# dependency aliases (Conn, Actor) defined inside create_app().
from collections.abc import Iterator
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from psycopg2.extensions import connection as PgConnection
from starlette.concurrency import run_in_threadpool

from .. import db, detection, loader
from ..config import Settings
from ..parsers import parse_auth_log, parse_falco_jsonl
from . import repository as repo
from .auth import ApiKeyStore, require_actor
from .metrics import ApiMetrics
from .models import AlertDetail, AlertPage, AlertType, AlertUpdate, IngestResult, Severity, Stats
from .pool import BlockingPool, PoolTimeout, connect_with_retry
from .workflow import InvalidTransition, Status

MAX_UPLOAD_BYTES = 5 * 1024 * 1024


def create_app(settings: Settings | None = None, keys: ApiKeyStore | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    keys = keys if keys is not None else ApiKeyStore.from_env()
    if not keys:
        raise RuntimeError("API_KEYS is empty: refusing to start an unauthenticated API")

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.pool = connect_with_retry(
            lambda: BlockingPool(1, settings.api_db_pool_size, settings.database_url,
                                 timeout=settings.api_db_pool_timeout),
            timeout_s=settings.api_db_startup_timeout)
        metrics.watch_pool(app.state.pool)
        conn = app.state.pool.getconn()
        try:
            db.apply_schema(conn)
            conn.commit()
        finally:
            app.state.pool.putconn(conn)
        yield
        app.state.pool.closeall()

    app = FastAPI(
        title="Security Pipeline API",
        version="4.2.0",
        description="Triage alerts produced by the detection pipeline and push logs into it.",
        lifespan=lifespan,
    )
    metrics = ApiMetrics()
    app.state.metrics = metrics
    app.middleware("http")(metrics.middleware)
    actor_dep = require_actor(keys)
    Actor = Annotated[str, Depends(actor_dep)]

    def get_conn(request: Request) -> Iterator[PgConnection]:
        """One pooled connection per request: commit on success, roll back on error."""
        pool: BlockingPool = request.app.state.pool
        conn = pool.getconn()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            pool.putconn(conn)

    Conn = Annotated[PgConnection, Depends(get_conn)]

    @app.exception_handler(PoolTimeout)
    async def pool_busy(_: Request, exc: PoolTimeout):
        metrics.pool_timeouts.inc()
        # Every connection is busy: ask the client to retry rather than failing hard.
        return JSONResponse(status_code=503, content={"detail": str(exc)}, headers={"Retry-After": "1"})

    @app.exception_handler(repo.NotFound)
    async def not_found(_: Request, exc: repo.NotFound):
        return JSONResponse(status_code=404, content={"detail": f"alert {exc.args[0]} not found"})

    @app.get("/metrics", tags=["ops"], include_in_schema=False)
    def prometheus_metrics():
        """Prometheus scrape target. No API key: keep it on an internal network (see README)."""
        return metrics.response()

    @app.get("/livez", tags=["ops"])
    def livez() -> dict:
        """Liveness: the process is up. Does not touch the database, so a database outage
        makes pods unready (see /health) instead of getting them restarted in a loop."""
        return {"status": "alive"}

    @app.get("/health", tags=["ops"])
    def health(conn: Conn) -> dict:
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
        return {"status": "ok"}

    @app.get("/v1/alerts", response_model=AlertPage, tags=["alerts"])
    def list_alerts(
        conn: Conn,
        _actor: Actor,
        severity: Annotated[list[Severity] | None, Query()] = None,
        alert_status: Annotated[list[Status] | None, Query(alias="status")] = None,
        alert_type: AlertType | None = None,
        entity: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
        cursor: str | None = None,
    ):
        filters = repo.AlertFilters(severity=severity, status=alert_status, alert_type=alert_type,
                                    entity=entity, since=since, until=until)
        try:
            items, next_cursor = repo.list_alerts(conn, filters, limit, cursor)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"items": items, "next_cursor": next_cursor}

    @app.get("/v1/alerts/{alert_id}", response_model=AlertDetail, tags=["alerts"])
    def get_alert(alert_id: int, conn: Conn, _actor: Actor):
        return repo.get_alert(conn, alert_id)

    @app.patch("/v1/alerts/{alert_id}", response_model=AlertDetail, tags=["alerts"])
    def update_alert(alert_id: int, body: AlertUpdate, conn: Conn, actor: Actor):
        """Change status (open, acknowledged, resolved, false_positive), assign, or add a note.

        Every change is written to the alert's history with the caller's key name.
        """
        try:
            repo.update_alert(conn, alert_id, actor, body.status, body.assignee, body.note)
        except InvalidTransition as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        return repo.get_alert(conn, alert_id)

    @app.get("/v1/stats", response_model=Stats, tags=["alerts"])
    def get_stats(conn: Conn, _actor: Actor):
        return repo.stats(conn)

    @app.post("/v1/ingest/{kind}", response_model=IngestResult, status_code=201, tags=["ingest"],
              openapi_extra={"requestBody": {"content": {"text/plain": {"schema": {"type": "string"}}}, "required": True}})
    async def ingest(
        kind: Literal["auth-log", "falco"],
        request: Request,
        _actor: Actor,
        detect: bool = Query(False, description="Run detection right after loading"),
    ):
        """Push raw log text: sshd auth.log lines, or Falco JSON lines. Re-sending the same lines is a no-op."""
        declared = request.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > MAX_UPLOAD_BYTES:  # reject before reading
            raise HTTPException(status_code=413, detail=f"body larger than {MAX_UPLOAD_BYTES} bytes")
        body = await request.body()
        if len(body) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail=f"body larger than {MAX_UPLOAD_BYTES} bytes")
        lines = body.decode("utf-8", errors="replace").splitlines()
        result = parse_auth_log(lines) if kind == "auth-log" else parse_falco_jsonl(lines)
        metrics.ingested.labels(kind, "parsed").inc(len(result.events))
        metrics.ingested.labels(kind, "skipped").inc(result.skipped)

        def work() -> IngestResult:
            pool: BlockingPool = request.app.state.pool
            conn = pool.getconn()
            try:
                if kind == "auth-log":
                    inserted = loader.insert_auth_events(conn, result.events, "api")
                else:
                    inserted = loader.insert_runtime_events(conn, result.events, "api")
                upserted = None
                if detect:
                    since = datetime.now(timezone.utc) - timedelta(hours=settings.lookback_hours)
                    if kind == "auth-log":
                        upserted = detection.detect_brute_force(
                            conn, since, settings.brute_force_threshold, settings.brute_force_window_minutes)
                    else:
                        upserted = detection.detect_runtime(conn, since)
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                pool.putconn(conn)
            return IngestResult(parsed=len(result.events), inserted=inserted, skipped_lines=result.skipped,
                                duplicates=len(result.events) - inserted, alerts_upserted=upserted)

        return await run_in_threadpool(work)  # psycopg2 is blocking; keep it off the event loop

    return app
