"""Reproducible benchmark on SIMULATED data. Never point it at a real database.

It drops and recreates every table in BENCH_DATABASE_URL, then measures:
  1. ETL throughput   - parse + load N OpenSSH log lines (default 1,000,000)
  2. Idempotency      - re-ingest the same files 3 times and count new rows
  3. Detection query  - brute-force SQL with and without the composite index
  4. Pagination       - keyset cursor vs OFFSET at a deep page
  5. API latency      - p50/p95 of GET /v1/alerts under concurrent load

Usage:
  BENCH_DATABASE_URL=postgresql://postgres@localhost/secpipe_bench \
  PYTHONPATH=src python scripts/benchmark.py --events 1000000 --out docs/benchmark.md
"""

from __future__ import annotations

import argparse
import asyncio
import os
import platform
import random
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import psycopg2
import psycopg2.errors

sys.path.insert(0, str(Path(__file__).resolve().parent))
from generate_sample_logs import sshd_line  # noqa: E402

from secpipe import db  # noqa: E402
from secpipe.api import repository as repo  # noqa: E402
from secpipe.detection import detect_brute_force  # noqa: E402
from secpipe.loader import ingest_directory  # noqa: E402

API_KEY = "bench:" + "b" * 32
NO_INDEX_CAP_S = 300


# ---------------------------------------------------------------- helpers
def reset_schema(conn) -> None:
    with conn.cursor() as cur:
        cur.execute("""
            DROP VIEW IF EXISTS alert_overview;
            DROP TABLE IF EXISTS alert_history, alerts, ip_reputation,
                                 auth_events, runtime_events, equipment_events;
        """)
    db.apply_schema(conn)
    conn.commit()


def count(conn, table: str) -> int:
    with conn.cursor() as cur:
        cur.execute(f"SELECT count(*) FROM {table}")
        return cur.fetchone()[0]


def median_ms(fn, runs: int = 5) -> float:
    samples = []
    for _ in range(runs):
        start = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - start) * 1000)
    return statistics.median(samples)


def write_logs(directory: Path, events: int, files: int, now: datetime, seed: int = 7) -> None:
    """Background traffic from many IPs over 24 h, plus brute-force bursts.

    About 1% of IPs are attackers that send bursts of failures; the rest are
    ordinary users who mostly succeed.
    """
    rng = random.Random(seed)
    normal_ips = [f"10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}" for _ in range(20_000)]
    attacker_ips = [f"203.0.{rng.randint(0, 255)}.{rng.randint(1, 254)}" for _ in range(200)]
    users = ["alice", "bob", "charlie", "deploy", "backup", "svc-api"]
    per_file = events // files
    pid = 1000
    for f in range(files):
        lines = []
        while len(lines) < per_file:
            pid += 1
            dt = now - timedelta(seconds=rng.randint(0, 24 * 3600))
            if rng.random() < 0.15:  # an attack burst: 5-40 failures a few seconds apart
                ip = rng.choice(attacker_ips)
                for i in range(rng.randint(5, 40)):
                    lines.append(sshd_line(dt + timedelta(seconds=i * rng.randint(1, 6)), "web-01", pid, False,
                                           rng.choice(["root", "admin", "oracle", "test"]), ip,
                                           invalid=rng.random() < 0.5))
            else:
                ok = rng.random() > 0.1
                lines.append(sshd_line(dt, "web-01", pid, ok, rng.choice(users), rng.choice(normal_ips),
                                       method="publickey" if ok else "password"))
        lines = lines[:per_file]
        lines.sort()  # syslog files are in time order
        (directory / f"auth_{f:02d}.log").write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------- 1 + 2
def bench_etl(conn, events: int, files: int, now: datetime) -> dict:
    tmp = Path(tempfile.mkdtemp(prefix="secpipe-bench-"))
    try:
        gen_start = time.perf_counter()
        write_logs(tmp, events, files, now)
        gen_s = time.perf_counter() - gen_start

        start = time.perf_counter()
        stats = ingest_directory(conn, tmp)  # no archive: files stay for the re-runs
        load_s = time.perf_counter() - start
        rows_after_first = count(conn, "auth_events")

        reruns = []
        for _ in range(3):
            start = time.perf_counter()
            again = ingest_directory(conn, tmp)
            reruns.append({"inserted": again.inserted, "seconds": time.perf_counter() - start})
        rows_after_reruns = count(conn, "auth_events")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return {
        "events": stats.parsed, "inserted": stats.inserted, "files": stats.files,
        "generate_s": gen_s, "load_s": load_s, "events_per_s": stats.parsed / load_s,
        "rows_after_first": rows_after_first, "rows_after_reruns": rows_after_reruns,
        "reruns": reruns,
    }


# ---------------------------------------------------------------- 3
def bench_detection(conn, now: datetime) -> dict:
    since = now - timedelta(hours=25)

    def run():
        detect_brute_force(conn, since, threshold=10, window_minutes=5)
        conn.rollback()  # measure the query, keep the table unchanged between runs

    detect_brute_force(conn, since, threshold=10, window_minutes=5)
    alerts = count(conn, "alerts")
    conn.rollback()

    with_index = median_ms(run)
    with conn.cursor() as cur:
        cur.execute("DROP INDEX idx_auth_status_ip_time")
        cur.execute("ANALYZE auth_events")
    conn.commit()
    # Without the index the success lookup scans the table once per candidate burst,
    # so it grows with rows x bursts: time one run, and stop it after the cap.
    with conn.cursor() as cur:
        cur.execute("SET statement_timeout = %s", (f"{NO_INDEX_CAP_S}s",))
    try:
        without_index = median_ms(run, runs=1)
        capped = False
    except psycopg2.errors.QueryCanceled:
        conn.rollback()
        without_index, capped = NO_INDEX_CAP_S * 1000.0, True
    with conn.cursor() as cur:
        cur.execute("RESET statement_timeout")
    conn.commit()
    with conn.cursor() as cur:
        cur.execute("CREATE INDEX idx_auth_status_ip_time ON auth_events (status, source_ip, event_time)")
        cur.execute("ANALYZE auth_events")
    conn.commit()
    return {"alerts": alerts, "with_index_ms": with_index, "without_index_ms": without_index,
            "without_index_capped": capped}


# ---------------------------------------------------------------- 4
def seed_alerts(conn, n: int, now: datetime) -> None:
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO alerts (alert_type, entity, severity, window_start, window_end, event_count, status)
            SELECT 'ssh_brute_force',
                   '198.51.' || (g / 250 %% 256) || '.' || (g %% 250 + 1),
                   (ARRAY['low','medium','high','critical'])[1 + g %% 4],
                   %(now)s - g * interval '1 minute',
                   %(now)s - g * interval '1 minute' + interval '5 minutes',
                   10 + g %% 50,
                   (ARRAY['open','acknowledged','resolved','false_positive'])[1 + g %% 4]
            FROM generate_series(1, %(n)s) AS g
            ON CONFLICT DO NOTHING
        """, {"now": now, "n": n})
        cur.execute("ANALYZE alerts")
    conn.commit()


def bench_pagination(conn, depth: int, page: int = 50) -> dict:
    filters = repo.AlertFilters()
    # Walk to the deep page once to get its cursor, the way a client would.
    with conn.cursor() as cur:
        cur.execute("""SELECT window_start, alert_id FROM alerts
                       ORDER BY window_start DESC, alert_id DESC OFFSET %s LIMIT 1""", (depth - 1,))
        ts, alert_id = cur.fetchone()
    cursor = repo.encode_cursor(ts, alert_id)

    offset_sql = f"""SELECT {repo.ALERT_COLUMNS} {repo.ALERT_FROM}
                     ORDER BY a.window_start DESC, a.alert_id DESC
                     LIMIT %(limit)s OFFSET %(offset)s"""

    def keyset():
        repo.list_alerts(conn, filters, page, cursor)

    def offset():
        with conn.cursor() as cur:
            cur.execute(offset_sql, {"limit": page, "offset": depth})
            cur.fetchall()

    def first_page():
        repo.list_alerts(conn, filters, page, None)

    # Same rows either way: check before timing.
    keyset_ids = [r["alert_id"] for r in repo.list_alerts(conn, filters, page, cursor)[0]]
    with conn.cursor() as cur:
        cur.execute(offset_sql, {"limit": page, "offset": depth})
        offset_ids = [r[0] for r in cur.fetchall()]
    assert keyset_ids == offset_ids, "keyset and OFFSET returned different rows"

    return {"depth": depth, "page": page, "first_page_ms": median_ms(first_page, 9),
            "keyset_ms": median_ms(keyset, 9), "offset_ms": median_ms(offset, 9)}


# ---------------------------------------------------------------- 5
def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def _load(base: str, requests: int, concurrency: int) -> tuple[list[float], list[int]]:
    latencies: list[float] = []
    errors: list[int] = []
    headers = {"X-API-Key": API_KEY.split(":", 1)[1]}
    queue: asyncio.Queue = asyncio.Queue()
    for i in range(requests):
        queue.put_nowait(i)

    async def worker(client: httpx.AsyncClient):
        cursor = None
        while True:
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            params = {"limit": 50}
            if cursor:
                params["cursor"] = cursor
            start = time.perf_counter()
            resp = await client.get(f"{base}/v1/alerts", params=params, headers=headers)
            latencies.append((time.perf_counter() - start) * 1000)
            if resp.status_code != 200:
                errors.append(resp.status_code)
                cursor = None
                continue
            cursor = resp.json()["next_cursor"]  # each worker pages deeper, like a real client

    async with httpx.AsyncClient(timeout=30) as client:
        await asyncio.gather(*(worker(client) for _ in range(concurrency)))
    return latencies, errors


def bench_api(database_url: str, requests: int, concurrency: int) -> dict:
    port = free_port()
    env = {**os.environ, "SECURITY_DATABASE_URL": database_url, "API_KEYS": API_KEY,
           "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "--factory", "secpipe.api.app:create_app",
         "--port", str(port), "--log-level", "warning"],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                if httpx.get(f"{base}/health", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        else:
            raise RuntimeError("API did not start: " + proc.stderr.read().decode()[-2000:])
        asyncio.run(_load(base, 50, 5))  # warm-up
        single, _ = asyncio.run(_load(base, 300, 1))  # one client at a time: no queueing
        single.sort()
        start = time.perf_counter()
        lat, errors = asyncio.run(_load(base, requests, concurrency))
        wall = time.perf_counter() - start
    finally:
        proc.terminate()
        proc.wait(timeout=10)
    lat.sort()
    return {"requests": len(lat), "concurrency": concurrency, "rps": len(lat) / wall,
            "p50_ms": lat[len(lat) // 2], "p95_ms": lat[int(len(lat) * 0.95) - 1],
            "p99_ms": lat[int(len(lat) * 0.99) - 1], "errors": len(errors),
            "single_p50_ms": single[len(single) // 2], "single_p95_ms": single[int(len(single) * 0.95) - 1]}


# ---------------------------------------------------------------- report
def report(r: dict) -> str:
    e, d, p, a = r["etl"], r["detection"], r["pagination"], r["api"]
    rerun_rows = ", ".join(str(x["inserted"]) for x in e["reruns"])
    rows = [
        (f"ETL: parse + load {e['events']:,} OpenSSH events ({e['files']} files)",
         f"{e['load_s']:.1f} s, **{e['events_per_s']:,.0f} events/s**"),
        ("Idempotency: same files re-ingested 3 times",
         f"new rows per re-run: {rerun_rows}; table stays at {e['rows_after_reruns']:,} rows"),
        (f"Brute-force detection over {e['rows_after_first']:,} events ({d['alerts']:,} alerts)",
         f"**{d['with_index_ms']:,.0f} ms** with the composite index, "
         + (f"over {d['without_index_ms'] / 1000:,.0f} s without (stopped at the cap;"
            f" over {d['without_index_ms'] / d['with_index_ms']:,.0f}x)"
            if d["without_index_capped"] else
            f"{d['without_index_ms']:,.0f} ms without ({d['without_index_ms'] / d['with_index_ms']:,.1f}x)")),
        (f"Page of {p['page']} alerts at row {p['depth']:,} of {r['alert_rows']:,}",
         f"keyset **{p['keyset_ms']:.2f} ms** vs OFFSET {p['offset_ms']:.1f} ms"
         f" (**{p['offset_ms'] / p['keyset_ms']:,.0f}x faster**); first page {p['first_page_ms']:.2f} ms"),
        (f"API `GET /v1/alerts` ({a['requests']:,} requests, {a['concurrency']} concurrent, 1 worker)",
         f"p50 {a['p50_ms']:.1f} ms, **p95 {a['p95_ms']:.1f} ms**, p99 {a['p99_ms']:.1f} ms,"
         f" {a['rps']:,.0f} req/s, {a['errors']} errors"),
        ("API `GET /v1/alerts`, one client at a time (300 requests)",
         f"p50 {a['single_p50_ms']:.1f} ms, **p95 {a['single_p95_ms']:.1f} ms**"),
    ]
    table = "\n".join(f"| {what} | {result} |" for what, result in rows)
    return f"""# Benchmark results

Measured {r['date']} on simulated data: one machine ({r['machine']}), PostgreSQL {r['pg']},
Python {r['python']}, everything on localhost. Numbers will differ on other hardware;
rerun `scripts/benchmark.py` to reproduce them.

| What | Result |
| --- | --- |
{table}

Method notes:
* Load time covers reading and parsing the files plus the batched `INSERT ... ON CONFLICT DO NOTHING`,
  one commit per file.
* Each detection timing is the median of 5 runs, rolled back so the alert table is unchanged.
* Keyset and OFFSET return the same {p['page']} rows (checked before timing); medians of 9 runs.
* API latency is measured from the client, with each simulated client following `next_cursor`.
  The load is twice the API's database pool (10 connections), so requests also queue for a connection.
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--events", type=int, default=1_000_000)
    parser.add_argument("--files", type=int, default=10)
    parser.add_argument("--alerts", type=int, default=500_000)
    parser.add_argument("--depth", type=int, default=250_000)
    parser.add_argument("--requests", type=int, default=2_000)
    parser.add_argument("--concurrency", type=int, default=20)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()

    url = os.getenv("BENCH_DATABASE_URL")
    if not url:
        sys.exit("Set BENCH_DATABASE_URL to a throwaway database: this script drops its tables.")

    now = datetime.now(timezone.utc).replace(microsecond=0)
    conn = psycopg2.connect(url)
    reset_schema(conn)
    with conn.cursor() as cur:
        cur.execute("SHOW server_version")
        pg = cur.fetchone()[0].split()[0]

    print("1-2. ETL + idempotency ...", flush=True)
    etl = bench_etl(conn, args.events, args.files, now)
    print(etl, flush=True)
    print("3. detection ...", flush=True)
    detection = bench_detection(conn, now)
    print(detection, flush=True)

    print("4. pagination ...", flush=True)
    with conn.cursor() as cur:
        cur.execute("TRUNCATE alerts CASCADE")
    conn.commit()
    seed_alerts(conn, args.alerts, now)
    pagination = bench_pagination(conn, args.depth)
    print(pagination, flush=True)
    alert_rows = count(conn, "alerts")
    conn.close()

    print("5. API ...", flush=True)
    api = bench_api(url, args.requests, args.concurrency)
    print(api, flush=True)

    result = {
        "date": now.strftime("%Y-%m-%d"), "machine": f"{platform.machine()}, {os.cpu_count()} vCPU",
        "pg": pg, "python": platform.python_version(), "alert_rows": alert_rows,
        "etl": etl, "detection": detection, "pagination": pagination, "api": api,
    }
    text = report(result)
    print(text)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
