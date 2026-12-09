import os

import psycopg2
import pytest

from secpipe import db


@pytest.fixture
def pg_url():
    url = os.getenv("TEST_DATABASE_URL")
    if not url:
        pytest.skip("TEST_DATABASE_URL not set")
    return url


@pytest.fixture
def pg(pg_url):
    """A connection to a freshly created schema. Never point this at real data."""
    conn = psycopg2.connect(pg_url)
    with conn.cursor() as cur:
        cur.execute("""
            DROP VIEW IF EXISTS alert_overview;
            DROP TABLE IF EXISTS alert_history, alerts, ip_reputation, auth_events, runtime_events, equipment_events;
        """)
    db.apply_schema(conn)
    conn.commit()
    yield conn
    conn.rollback()
    conn.close()
