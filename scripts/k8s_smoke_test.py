"""End-to-end check of a Kubernetes deployment (run by CI after k8s/deploy.sh).

Expects port-forwards: the api Service on API_URL and the prometheus Service on PROM_URL.

  1. liveness and readiness answer
  2. sample SSH logs pushed through the API produce the expected brute-force alerts
  3. /metrics counts the requests
  4. Prometheus discovered and scrapes every API pod, and the SLO recording rules evaluate
"""

from __future__ import annotations

import os
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
from generate_sample_logs import build_auth_lines  # noqa: E402

API = os.environ.get("API_URL", "http://127.0.0.1:8000")
PROM = os.environ.get("PROM_URL", "http://127.0.0.1:9090")
KEY = os.environ["API_KEY"]
REPLICAS = int(os.environ.get("API_REPLICAS", "2"))


def check(ok: bool, what: str) -> None:
    print(("PASS " if ok else "FAIL ") + what, flush=True)
    if not ok:
        sys.exit(1)


def prom_query(q: str) -> list:
    r = httpx.get(f"{PROM}/api/v1/query", params={"query": q}, timeout=10).json()
    return r["data"]["result"]


def main() -> None:
    h = {"X-API-Key": KEY}
    check(httpx.get(f"{API}/livez").status_code == 200, "GET /livez")
    check(httpx.get(f"{API}/health").status_code == 200, "GET /health (database reachable)")

    lines = "\n".join(build_auth_lines(datetime.now(timezone.utc), random.Random(7)))
    r = httpx.post(f"{API}/v1/ingest/auth-log?detect=true", content=lines, headers=h, timeout=30)
    check(r.status_code == 201, f"POST /v1/ingest/auth-log -> {r.status_code} {r.text[:120]}")
    alerts = httpx.get(f"{API}/v1/alerts", params={"alert_type": "ssh_brute_force"}, headers=h).json()["items"]
    severities = {a["entity"]: a["severity"] for a in alerts}
    check(severities.get("185.220.101.42") == "high", f"fast brute force -> high ({severities})")
    check(severities.get("45.155.205.99") == "critical", "brute force then login -> critical")
    check("185.220.101.43" not in severities, "slow scanner does not alert")

    for _ in range(30):  # some traffic for the latency histogram
        httpx.get(f"{API}/v1/alerts", headers=h)
    check("http_requests_total" in httpx.get(f"{API}/metrics").text, "GET /metrics exposes counters")

    deadline = time.time() + 120
    pods = []
    while time.time() < deadline:
        pods = [s for s in prom_query('up{job="api"}') if s["value"][1] == "1"]
        if len(pods) >= REPLICAS:
            break
        time.sleep(5)
    check(len(pods) >= REPLICAS, f"Prometheus scrapes {len(pods)} API pods separately "
                                 f"({sorted(p['metric'].get('pod', '?') for p in pods)})")
    # The 30+ requests show up once Prometheus has scraped both pods again (every 15 s).
    deadline, counted = time.time() + 90, 0.0
    while time.time() < deadline:
        total = prom_query('sum(http_requests_total{route="/v1/alerts"})')
        counted = float(total[0]["value"][1]) if total else 0.0
        if counted >= 31:
            break
        time.sleep(5)
    check(counted >= 31, f"per-pod counters add up in Prometheus ({counted:.0f} requests)")
    rules = httpx.get(f"{PROM}/api/v1/rules", timeout=10).json()["data"]["groups"]
    health = {r["name"]: r["health"] for g in rules for r in g["rules"]}
    check(len(health) >= 15 and all(v == "ok" for v in health.values()),
          f"{len(health)} SLO rules load and evaluate")


if __name__ == "__main__":
    main()
