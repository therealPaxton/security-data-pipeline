"""Pipeline steps, shared by the Airflow DAG and the command line."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from . import db, detection, enrichment, loader
from .config import Settings

log = logging.getLogger(__name__)


def init_db(settings: Settings) -> None:
    with db.connect(settings.database_url) as conn:
        db.apply_schema(conn)


def ingest(settings: Settings) -> dict:
    with db.connect(settings.database_url) as conn:
        db.apply_schema(conn)
        stats = loader.ingest_directory(conn, settings.incoming_dir, settings.archive_dir)
    log.info("ingest: %s", stats)
    return stats.__dict__


def detect(settings: Settings, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    since = now - timedelta(hours=settings.lookback_hours)
    with db.connect(settings.database_url) as conn:
        brute = detection.detect_brute_force(
            conn, since, settings.brute_force_threshold, settings.brute_force_window_minutes
        )
        runtime = detection.detect_runtime(conn, since)
        equipment = detection.detect_equipment_alarms(conn, since, settings.equipment_storm_threshold)
    result = {"brute_force_alerts": brute, "runtime_alerts": runtime, "equipment_alerts": equipment}
    log.info("detect: %s", result)
    return result


def enrich(settings: Settings) -> dict:
    with db.connect(settings.database_url) as conn:
        count = enrichment.enrich_alert_ips(
            conn,
            settings.abuseipdb_api_key,
            settings.enable_ip_api_fallback,
            settings.reputation_ttl_hours,
        )
    log.info("enrich: %d IPs", count)
    return {"enriched_ips": count}
