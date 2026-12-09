"""Database helpers."""

from __future__ import annotations

from contextlib import contextmanager
from importlib import resources
from typing import Iterator

import psycopg2
from psycopg2.extensions import connection as PgConnection


@contextmanager
def connect(database_url: str) -> Iterator[PgConnection]:
    """Open a connection; commit on success, roll back on error."""
    conn = psycopg2.connect(database_url)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


SCHEMA_LOCK_ID = 7_270_717  # any constant shared by every process that migrates


def apply_schema(conn: PgConnection) -> None:
    """Apply schema.sql. Several processes (API workers, Airflow) may start at once,
    so a transaction-scoped advisory lock lets only one of them run DDL at a time."""
    sql = resources.files("secpipe").joinpath("schema.sql").read_text(encoding="utf-8")
    with conn.cursor() as cur:
        cur.execute("SELECT pg_advisory_xact_lock(%s)", (SCHEMA_LOCK_ID,))
        cur.execute(sql)
