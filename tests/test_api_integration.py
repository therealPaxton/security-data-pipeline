"""HTTP-level tests: FastAPI TestClient against a real Postgres (TEST_DATABASE_URL)."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from generate_sample_logs import build_auth_lines, build_falco_lines
from prometheus_client.parser import text_string_to_metric_families

from secpipe.api.app import create_app
from secpipe.api.auth import ApiKeyStore
from secpipe.config import Settings

pytestmark = pytest.mark.integration

KEY = "analyst-key-0123456789"
AUTH = {"X-API-Key": KEY}


@pytest.fixture
def client(pg, pg_url):
    settings = Settings(
        database_url=pg_url, abuseipdb_api_key=None, enable_ip_api_fallback=False,
        brute_force_threshold=5, brute_force_window_minutes=5, lookback_hours=24,
        reputation_ttl_hours=24, incoming_dir=Path("unused"), archive_dir=Path("unused"),
    )
    app = create_app(settings, ApiKeyStore(f"alice:{KEY}"))
    with TestClient(app) as c:
        yield c


@pytest.fixture
def seeded(client):
    """Push one batch of sample logs through the API and run detection."""
    import random

    now = datetime.now(timezone.utc)
    auth = "\n".join(build_auth_lines(now, random.Random(3)))
    falco = "\n".join(build_falco_lines(now, random.Random(3)))
    r1 = client.post("/v1/ingest/auth-log?detect=true", content=auth, headers=AUTH)
    r2 = client.post("/v1/ingest/falco?detect=true", content=falco, headers=AUTH)
    assert r1.status_code == r2.status_code == 201, (r1.text, r2.text)
    return client, r1.json(), auth


def test_health_needs_no_key(client):
    assert client.get("/health").json() == {"status": "ok"}


@pytest.mark.parametrize("path", ["/v1/alerts", "/v1/alerts/1", "/v1/stats"])
def test_endpoints_require_key(client, path):
    assert client.get(path).status_code == 401
    assert client.get(path, headers={"X-API-Key": "nope"}).status_code == 401


def test_ingest_is_idempotent(seeded):
    client, first, auth = seeded
    assert first["inserted"] == first["parsed"] > 0 and first["alerts_upserted"] == 2
    again = client.post("/v1/ingest/auth-log", content=auth, headers=AUTH).json()
    assert again["inserted"] == 0 and again["duplicates"] == first["parsed"]


def test_list_filters_and_shape(seeded):
    client, _, _ = seeded
    body = client.get("/v1/alerts", params={"alert_type": "ssh_brute_force"}, headers=AUTH).json()
    assert {a["entity"]: a["severity"] for a in body["items"]} == {
        "185.220.101.42": "high", "45.155.205.99": "critical"}
    assert all(a["status"] == "open" for a in body["items"])

    crit = client.get("/v1/alerts", params=[("severity", "critical")], headers=AUTH).json()["items"]
    assert crit and all(a["severity"] == "critical" for a in crit)
    assert client.get("/v1/alerts", params={"severity": "urgent"}, headers=AUTH).status_code == 422


def test_pagination_walks_every_alert_once(seeded):
    client, _, _ = seeded
    everything = client.get("/v1/alerts", params={"limit": 200}, headers=AUTH).json()["items"]
    seen, cursor = [], None
    while True:
        params = {"limit": 1, **({"cursor": cursor} if cursor else {})}
        page = client.get("/v1/alerts", params=params, headers=AUTH).json()
        seen += [a["alert_id"] for a in page["items"]]
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert seen == [a["alert_id"] for a in everything]
    assert len(seen) == len(set(seen)) >= 3
    assert client.get("/v1/alerts", params={"cursor": "garbage!"}, headers=AUTH).status_code == 400


def alert_id_for(client, entity):
    items = client.get("/v1/alerts", params={"entity": entity}, headers=AUTH).json()["items"]
    return items[0]["alert_id"]


def test_detail_includes_raw_events(seeded):
    client, _, _ = seeded
    detail = client.get(f"/v1/alerts/{alert_id_for(client, '45.155.205.99')}", headers=AUTH).json()
    statuses = {e["status"] for e in detail["related_events"]}
    assert statuses == {"FAILED", "SUCCESS"}  # the burst and the login that followed it
    assert detail["details"]["success_user"] == "deploy"
    assert client.get("/v1/alerts/999999", headers=AUTH).status_code == 404


def test_triage_workflow_and_audit_trail(seeded):
    client, _, _ = seeded
    aid = alert_id_for(client, "185.220.101.42")
    url = f"/v1/alerts/{aid}"

    r = client.patch(url, json={"status": "acknowledged", "assignee": "bo-yan"}, headers=AUTH)
    assert r.status_code == 200 and r.json()["assignee"] == "bo-yan"
    r = client.patch(url, json={"status": "resolved", "note": "blocked at firewall"}, headers=AUTH)
    assert r.json()["status"] == "resolved" and r.json()["resolved_at"] is not None

    bad = client.patch(url, json={"status": "acknowledged"}, headers=AUTH)
    assert bad.status_code == 409 and "allowed: open" in bad.json()["detail"]
    assert client.patch(url, json={}, headers=AUTH).status_code == 422

    reopened = client.patch(url, json={"status": "open"}, headers=AUTH).json()
    assert reopened["resolved_at"] is None
    history = [(h["actor"], h["from_status"], h["to_status"]) for h in reopened["history"]]
    assert history == [("alice", "open", "acknowledged"), ("alice", "acknowledged", "resolved"),
                       ("alice", "resolved", "open")]

    # Re-running detection updates counts but must not undo an analyst's triage.
    client.patch(url, json={"status": "acknowledged"}, headers=AUTH)
    client.post("/v1/ingest/auth-log?detect=true", content="", headers=AUTH)
    assert client.get(url, headers=AUTH).json()["status"] == "acknowledged"


def test_stats(seeded):
    client, _, _ = seeded
    s = client.get("/v1/stats", headers=AUTH).json()
    assert s["open_by_severity"]["critical"] >= 1
    assert s["failed_logins_24h"] > 30
    assert s["top_attackers"][0]["entity"] == "185.220.101.42"


def test_upload_size_limit(client):
    big = "x" * (5 * 1024 * 1024 + 1)
    assert client.post("/v1/ingest/auth-log", content=big, headers=AUTH).status_code == 413


def test_refuses_to_start_without_keys(pg_url):
    with pytest.raises(RuntimeError):
        create_app(Settings(pg_url, None, False, 5, 5, 24, 24, Path("."), Path(".")), ApiKeyStore(""))


def test_since_filter(seeded):
    client, _, _ = seeded
    future = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    assert client.get("/v1/alerts", params={"since": future}, headers=AUTH).json()["items"] == []


# ---- GET /metrics: Prometheus exposition of traffic, latency, pool and ingest metrics


def samples(client):
    r = client.get("/metrics")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/plain")
    out = {}
    for family in text_string_to_metric_families(r.text):
        for s in family.samples:
            out[(s.name, tuple(sorted(s.labels.items())))] = s.value
    return out


def value(metrics, name, **labels):
    return metrics.get((name, tuple(sorted(labels.items()))), 0.0)


def test_requests_are_counted_by_route_template_and_status(seeded):
    client, _, _ = seeded
    alert_id = client.get("/v1/alerts", headers=AUTH).json()["items"][0]["alert_id"]
    client.get(f"/v1/alerts/{alert_id}", headers=AUTH)
    client.get("/v1/alerts/999999", headers=AUTH)   # 404
    client.get("/v1/alerts")                        # 401, no key
    m = samples(client)

    # One label value per route template, not per alert id: label cardinality stays bounded.
    assert value(m, "http_requests_total", method="GET", route="/v1/alerts/{alert_id}", status="200") == 1
    assert value(m, "http_requests_total", method="GET", route="/v1/alerts/{alert_id}", status="404") == 1
    assert value(m, "http_requests_total", method="GET", route="/v1/alerts", status="401") == 1
    routes = {dict(labels).get("route") for _, labels in m}
    assert f"/v1/alerts/{alert_id}" not in routes and "/v1/alerts/999999" not in routes
    assert value(m, "http_request_duration_seconds_count", method="GET", route="/v1/alerts/{alert_id}") == 2


def test_unknown_paths_share_one_label(client):
    for i in range(5):
        client.get(f"/random-{i}")
    m = samples(client)
    assert value(m, "http_requests_total", method="GET", route="unmatched", status="404") == 5


def test_pool_and_ingest_metrics(seeded):
    client, ingest, _ = seeded
    m = samples(client)
    assert value(m, "db_pool_size") == 10
    assert value(m, "db_pool_in_use") == 0            # every connection was returned
    assert value(m, "db_pool_wait_seconds_count") > 0  # each request recorded its wait
    assert value(m, "db_pool_timeouts_total") == 0
    assert value(m, "ingested_events_total", kind="auth-log", outcome="parsed") == ingest["parsed"]


def test_metrics_need_no_api_key(client):
    assert client.get("/metrics").status_code == 200


def test_livez_does_not_need_the_database(pg_url):
    """Liveness must stay up during a DB outage, or Kubernetes restarts healthy pods in a loop."""
    from secpipe.api.pool import PoolTimeout

    settings = Settings(
        database_url=pg_url, abuseipdb_api_key=None, enable_ip_api_fallback=False,
        brute_force_threshold=5, brute_force_window_minutes=5, lookback_hours=24,
        reputation_ttl_hours=24, incoming_dir=Path("unused"), archive_dir=Path("unused"),
    )
    app = create_app(settings, ApiKeyStore(f"alice:{KEY}"))
    with TestClient(app) as c:
        def no_connection():
            raise PoolTimeout("database down")

        app.state.pool.getconn = no_connection  # every DB access now fails
        assert c.get("/livez").status_code == 200
        assert c.get("/health").status_code == 503
