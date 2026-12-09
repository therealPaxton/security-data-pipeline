"""End-to-end tests against a real Postgres (TEST_DATABASE_URL)."""

import json
from datetime import datetime, timedelta, timezone

import pytest
from generate_sample_logs import generate

from secpipe import detection, enrichment, loader
from secpipe.parsers import parse_auth_log, parse_falco_jsonl
from tests.test_enrichment import IP_API_OK, FakeSession

pytestmark = pytest.mark.integration

NOW = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)
SINCE = NOW - timedelta(hours=24)


def ssh(dt, ok, user, ip):
    word = "Accepted" if ok else "Failed"
    return f"{dt:%b} {dt.day:>2} {dt:%H:%M:%S} web-01 sshd[1]: {word} password for {user} from {ip} port {dt.second + 40000} ssh2"


def load_lines(pg, lines):
    events = parse_auth_log(lines, NOW).events
    loader.insert_auth_events(pg, events)
    pg.commit()


def alerts(pg):
    with pg.cursor() as cur:
        cur.execute("SELECT entity, severity, event_count, details FROM alerts ORDER BY entity")
        return cur.fetchall()


def test_threshold_and_window(pg):
    t0 = NOW - timedelta(hours=1)
    lines = [ssh(t0 + timedelta(seconds=10 * i), False, "root", "185.220.101.42") for i in range(5)]
    lines += [ssh(t0 + timedelta(seconds=10 * i), False, "root", "185.220.101.50") for i in range(4)]
    # 5 failures, but 6 minutes apart: never 5 inside one 5-minute window.
    lines += [ssh(t0 + timedelta(minutes=6 * i), False, "root", "185.220.101.60") for i in range(5)]
    load_lines(pg, lines)

    detection.detect_brute_force(pg, SINCE, threshold=5, window_minutes=5)
    pg.commit()
    assert [(e, s, n) for e, s, n, _ in alerts(pg)] == [("185.220.101.42", "high", 5)]


def test_success_after_burst_is_critical(pg):
    t0 = NOW - timedelta(hours=1)
    lines = [ssh(t0 + timedelta(seconds=5 * i), False, "deploy", "45.155.205.99") for i in range(8)]
    lines.append(ssh(t0 + timedelta(seconds=60), True, "deploy", "45.155.205.99"))
    load_lines(pg, lines)

    detection.detect_brute_force(pg, SINCE, threshold=5, window_minutes=5)
    pg.commit()
    [(entity, severity, count, details)] = alerts(pg)
    assert severity == "critical"
    assert details["success_user"] == "deploy"
    assert count == 8


def test_two_separate_bursts_make_two_alerts(pg):
    t0 = NOW - timedelta(hours=2)
    lines = [ssh(t0 + timedelta(seconds=5 * i), False, "root", "185.220.101.42") for i in range(6)]
    lines += [ssh(t0 + timedelta(minutes=40, seconds=5 * i), False, "root", "185.220.101.42") for i in range(6)]
    load_lines(pg, lines)
    assert detection.detect_brute_force(pg, SINCE, 5, 5) == 2


def test_full_run_on_sample_files_is_idempotent(pg, tmp_path):
    incoming, archive = tmp_path / "in", tmp_path / "archive"
    generate(incoming, now=NOW, seed=7)

    first = loader.ingest_directory(pg, incoming, archive)
    assert first.files == 2 and first.inserted == first.parsed > 0
    assert first.skipped_lines > 0  # the "Connection closed" noise lines
    assert list(incoming.iterdir()) == []

    # Same files delivered again (e.g. a retry): nothing new is inserted.
    for path in archive.iterdir():
        path.rename(incoming / path.name)
    again = loader.ingest_directory(pg, incoming, None)
    assert again.inserted == 0

    for _ in range(2):  # detection twice -> still one row per incident
        detection.detect_brute_force(pg, SINCE, 5, 5)
        detection.detect_runtime(pg, SINCE)
        pg.commit()

    rows = {(e, s) for e, s, _, _ in alerts(pg)}
    assert ("185.220.101.42", "high") in rows
    assert ("45.155.205.99", "critical") in rows
    assert not any(e == "185.220.101.43" for e, _ in rows)  # slow scanner stays below threshold
    assert not any(e.startswith(("10.", "192.168.", "172.16.")) for e, _ in rows)
    with pg.cursor() as cur:
        cur.execute("SELECT count(*), count(DISTINCT (alert_type, entity, window_start)) FROM alerts")
        total, distinct = cur.fetchone()
    assert total == distinct


def test_enrichment_caches_results_alongside_runtime_alerts(pg):
    t0 = NOW - timedelta(hours=1)
    load_lines(pg, [ssh(t0 + timedelta(seconds=i), False, "root", "45.155.205.99") for i in range(6)])
    # A runtime alert's entity is not an IP; enrichment and the view must cope with it.
    falco_line = json.dumps({"time": "2026-12-03T11:00:00.000000001Z", "rule": "Clear Log Activities",
                             "priority": "Error", "output_fields": {"container.name": "prod-web"}, "tags": []})
    loader.insert_runtime_events(pg, parse_falco_jsonl([falco_line]).events)
    detection.detect_brute_force(pg, SINCE, 5, 5)
    detection.detect_runtime(pg, SINCE)

    session = FakeSession({"http://ip-api.com/json/": IP_API_OK})
    assert enrichment.enrich_alert_ips(pg, None, True, ttl_hours=24, session=session) == 1
    assert enrichment.enrich_alert_ips(pg, None, True, ttl_hours=24, session=session) == 0
    assert len(session.calls) == 1

    with pg.cursor() as cur:
        cur.execute("SELECT alert_type, country, is_hosting, intel_source FROM alert_overview ORDER BY alert_type")
        assert cur.fetchall() == [("falco_runtime", None, None, None), ("ssh_brute_force", "RU", True, "ip-api")]
