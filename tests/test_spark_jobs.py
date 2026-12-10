"""PySpark job: validation, deduplication, idempotent loads, and parity with the Postgres rule.

Skipped unless pyspark (and Java) are installed: pip install -r requirements-spark.txt
"""

from __future__ import annotations

import os
import random
import time
from datetime import datetime, timedelta, timezone

import pytest

# PySpark hands timestamps back in the process's local time zone; run the tests in UTC so the
# values compare directly with the Python parser's (which are UTC).
os.environ["TZ"] = "UTC"
time.tzset()

pyspark = pytest.importorskip("pyspark")

from generate_sample_logs import build_auth_lines, sshd_line  # noqa: E402

from secpipe import detection, loader  # noqa: E402
from secpipe.parsers import parse_auth_log  # noqa: E402
from secpipe.spark_jobs import detect_brute_force, ingest, parse_auth_lines, session  # noqa: E402

NOW = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def spark():
    s = session("secpipe-tests", master="local[2]")
    yield s
    s.stop()


def lines_df(spark, lines):
    return spark.createDataFrame([(line,) for line in lines], "value string")


def mixed_traffic(seed: int, attackers: int = 25) -> list[str]:
    """Sample logs plus many random attackers: fast, slow, burst-then-login, ties in time."""
    rng = random.Random(seed)
    lines = build_auth_lines(NOW, rng)
    pid = 5000
    for a in range(attackers):
        ip = f"198.51.100.{a + 1}"
        t = NOW - timedelta(minutes=rng.randint(10, 600))
        for _ in range(rng.randint(1, 4)):  # several bursts per IP, some gaps longer than the window
            for _ in range(rng.randint(2, 15)):
                pid += 1
                t += timedelta(seconds=rng.choice([0, 1, 5, 20, 45, 90]))  # 0 = same-second ties
                lines.append(sshd_line(t, "web-02", pid, False, rng.choice(["root", "admin", "test"]), ip,
                                       invalid=rng.random() < 0.3))
            if rng.random() < 0.3:
                lines.append(sshd_line(t + timedelta(seconds=rng.randint(1, 400)), "web-02", pid + 1, True,
                                       "deploy", ip, method="password"))
            t += timedelta(minutes=rng.choice([2, 4, 6, 11, 30]))
    rng.shuffle(lines)  # file order does not matter
    return lines


def test_validation_matches_the_python_parser(spark):
    lines = mixed_traffic(1) + ["garbage", "Dec  9 11:00:00 web-01 sshd[1]: Connection closed by 10.0.0.1", ""]
    events, rejected = parse_auth_lines(lines_df(spark, lines), NOW)
    py = parse_auth_log(lines, NOW)

    assert events.count() == len(py.events)
    assert rejected.count() == py.skipped
    got = {(r.event_hash, r.event_time.replace(tzinfo=timezone.utc), r.source_ip, r.username, r.status, r.invalid_user)
           for r in events.collect()}
    want = {(e.event_hash, e.event_time, e.source_ip, e.username, e.status, e.invalid_user) for e in py.events}
    assert got == want  # same rows, same hashes as the Postgres loader


def test_year_rollover(spark):
    reference = datetime(2027, 1, 1, 0, 5, tzinfo=timezone.utc)
    line = "Dec 31 23:59:00 web-01 sshd[1]: Failed password for root from 203.0.113.9 port 4000 ssh2"
    (row,) = parse_auth_lines(lines_df(spark, [line]), reference)[0].collect()
    assert row.event_time == datetime(2026, 12, 31, 23, 59)


def test_ingest_is_idempotent_and_deduplicates(spark, tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    lines = mixed_traffic(2)
    (raw / "a.log").write_text("\n".join(lines) + "\nnot an sshd line\n")
    (raw / "b.log").write_text("\n".join(lines[:100]) + "\n")  # the same lines delivered twice
    lake = str(tmp_path / "lake")

    first = ingest(spark, str(raw), lake, NOW)
    py = parse_auth_log(lines + ["not an sshd line"] + lines[:100], NOW)
    unique = {e.event_hash for e in py.events}
    assert first.rejected == py.skipped  # the junk line plus the sample's own non-sshd lines
    assert first.duplicates == len(py.events) - len(unique)  # the re-delivered lines
    stored = spark.read.parquet(f"{lake}/auth_events")
    rows = stored.count()
    assert rows == len(unique) == first.parsed - first.duplicates
    assert stored.select("event_date").distinct().count() >= 1  # partitioned by day

    ingest(spark, str(raw), lake, NOW)  # re-run: partitions are overwritten, not appended
    assert spark.read.parquet(f"{lake}/auth_events").count() == rows


def test_detection_finds_the_sample_attacks(spark):
    events, _ = parse_auth_lines(lines_df(spark, build_auth_lines(NOW, random.Random(3))), NOW)
    alerts = {r.entity: r.severity for r in detect_brute_force(events, NOW - timedelta(hours=24), 5, 5).collect()}
    assert alerts == {"185.220.101.42": "high", "45.155.205.99": "critical"}  # the slow scanner is ignored


@pytest.mark.integration
@pytest.mark.parametrize("seed", [11, 12, 13])
def test_spark_and_postgres_find_identical_alerts(spark, pg, seed):
    """The two implementations of the brute-force rule agree alert for alert."""
    lines = mixed_traffic(seed)
    since = NOW - timedelta(hours=24)

    py = parse_auth_log(lines, NOW)
    loader.insert_auth_events(pg, py.events, "test")
    pg.commit()
    detection.detect_brute_force(pg, since, threshold=5, window_minutes=5)
    pg.commit()
    with pg.cursor() as cur:
        cur.execute("""SELECT entity, severity, window_start, window_end, event_count,
                              (details->>'peak_failures_in_window')::int
                       FROM alerts WHERE alert_type = 'ssh_brute_force'""")
        in_postgres = set(cur.fetchall())

    events, _ = parse_auth_lines(lines_df(spark, lines), NOW)
    in_spark = {(r.entity, r.severity, r.window_start.replace(tzinfo=timezone.utc),
                 r.window_end.replace(tzinfo=timezone.utc), r.event_count, r.peak_failures)
                for r in detect_brute_force(events, since, 5, 5).collect()}

    assert len(in_postgres) > 10  # the data really exercises the rule
    assert in_spark == in_postgres


def test_results_do_not_depend_on_the_machine_time_zone(spark):
    """PySpark turns naive datetimes into local time. A non-UTC machine once shifted the detection
    window by 8 hours and dropped 29% of the alerts in the 1M-event benchmark (10,030 vs 14,166)."""
    lines = mixed_traffic(21)
    since = NOW - timedelta(hours=6)

    def alerts():
        events, _ = parse_auth_lines(lines_df(spark, lines), NOW)
        return sorted((r.entity, r.event_count) for r in detect_brute_force(events, since, 5, 5).collect())

    in_utc = alerts()
    try:
        os.environ["TZ"] = "America/Los_Angeles"
        time.tzset()
        assert alerts() == in_utc
    finally:
        os.environ["TZ"] = "UTC"
        time.tzset()
    with pytest.raises(ValueError):
        detect_brute_force(parse_auth_lines(lines_df(spark, lines), NOW)[0], since.replace(tzinfo=None), 5, 5)
