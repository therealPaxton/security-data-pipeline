"""Load parsed events into Postgres.

Loads are idempotent: every event carries a content hash with a UNIQUE
constraint, so re-running a file (e.g. an Airflow retry) inserts nothing new.
"""

from __future__ import annotations

import logging
import shutil
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from psycopg2.extensions import connection as PgConnection
from psycopg2.extras import execute_values

from .parsers import AuthEvent, RuntimeEvent, parse_auth_log, parse_falco_jsonl

log = logging.getLogger(__name__)


@dataclass
class LoadStats:
    files: int = 0
    parsed: int = 0
    inserted: int = 0
    skipped_lines: int = 0


def insert_auth_events(conn: PgConnection, events: list[AuthEvent], source_file: str | None = None) -> int:
    if not events:
        return 0
    rows = [
        (e.event_time, e.host, e.source_ip, e.username, e.auth_method, e.status,
         e.invalid_user, source_file, e.event_hash)
        for e in events
    ]
    with conn.cursor() as cur:
        inserted = execute_values(
            cur,
            """
            INSERT INTO auth_events (event_time, host, source_ip, username, auth_method,
                                     status, invalid_user, source_file, event_hash)
            VALUES %s
            ON CONFLICT (event_hash) DO NOTHING
            RETURNING 1
            """,
            rows,
            fetch=True,
        )
    return len(inserted)


def insert_runtime_events(conn: PgConnection, events: list[RuntimeEvent], source_file: str | None = None) -> int:
    if not events:
        return 0
    rows = [
        (e.event_time, e.rule_name, e.priority, e.container_name, e.process_cmdline,
         e.mitre_tactic, source_file, e.event_hash)
        for e in events
    ]
    with conn.cursor() as cur:
        inserted = execute_values(
            cur,
            """
            INSERT INTO runtime_events (event_time, rule_name, priority, container_name,
                                        process_cmdline, mitre_tactic, source_file, event_hash)
            VALUES %s
            ON CONFLICT (event_hash) DO NOTHING
            RETURNING 1
            """,
            rows,
            fetch=True,
        )
    return len(inserted)


def ingest_directory(conn: PgConnection, incoming: Path, archive: Path | None = None) -> LoadStats:
    """Ingest every *.log (sshd) and *.jsonl (Falco) file in `incoming`.

    Each file is committed on its own, then moved to `archive` so the next run
    does not read it again.
    """
    stats = LoadStats()
    for path in sorted(incoming.glob("*")):
        if path.suffix == ".log":
            with path.open(encoding="utf-8", errors="replace") as fh:
                result = parse_auth_log(fh)
            inserted = insert_auth_events(conn, result.events, path.name)
        elif path.suffix == ".jsonl":
            with path.open(encoding="utf-8", errors="replace") as fh:
                result = parse_falco_jsonl(fh)
            inserted = insert_runtime_events(conn, result.events, path.name)
        else:
            continue
        conn.commit()
        stats.files += 1
        stats.parsed += len(result.events)
        stats.inserted += inserted
        stats.skipped_lines += result.skipped
        log.info("%s: parsed=%d inserted=%d skipped=%d",
                 path.name, len(result.events), inserted, result.skipped)
        if archive is not None:
            archive.mkdir(parents=True, exist_ok=True)
            dest = archive / path.name
            if dest.exists():
                stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f")
                dest = archive / f"{path.stem}.{stamp}{path.suffix}"
            shutil.move(str(path), dest)
    return stats
