# Service level objectives for the triage API

The API is what an analyst uses to page through alerts and triage them, so it gets two SLOs:
one for "does it answer" and one for "does the alert list load fast enough".

| SLO | SLI (what is measured) | Target | Window |
|---|---|---|---|
| Availability | requests that do not return 5xx ÷ all requests (excluding `/metrics`) | **99.9%** | 30 days |
| Latency | `GET /v1/alerts` requests finished within 200 ms ÷ all `GET /v1/alerts` | **95%** | 30 days |

Why these numbers:

* **99.9%** leaves an error budget of 0.1% of requests, about 43 minutes of full outage in 30 days.
  The API sits behind one PostgreSQL instance, so promising more than its database could deliver
  would make the SLO meaningless.
* **200 ms at the 95th percentile** keeps paging through alerts feeling instant. On the benchmark
  machine p95 is about 10 ms for one client and about 150 ms at 20 concurrent clients (below), so
  the target holds under load with some margin.
* 4xx responses (bad API key, unknown alert) are the client's error and do not count against the
  availability SLO. 503s from a full connection pool do: the user did not get an answer.

## How it is measured

The API exports Prometheus metrics at `GET /metrics` (`src/secpipe/api/metrics.py`):

| Metric | Type | Used for |
|---|---|---|
| `http_requests_total{method,route,status}` | counter | availability SLI, traffic |
| `http_request_duration_seconds{method,route}` | histogram, 200 ms is a bucket edge | latency SLI, p50/p95/p99 |
| `db_pool_wait_seconds` | histogram | time a request waits for a DB connection |
| `db_pool_in_use`, `db_pool_size` | gauges | pool saturation |
| `db_pool_timeouts_total` | counter | requests turned away with 503 |
| `ingested_events_total{kind,outcome}` | counter | lines parsed and skipped by the ingest API |

`route` is the path template (`/v1/alerts/{alert_id}`), so label values stay bounded no matter
which URLs clients request; unknown paths all share `route="unmatched"`. `/metrics` needs no API
key, so it must stay on an internal network: Docker Compose publishes it only on 127.0.0.1, and
Prometheus reaches it over the Compose network.

Prometheus (`prometheus/prometheus.yml`) scrapes it every 15 s and keeps 30 days, the SLO window.
Recording rules in `prometheus/slo_rules.yml` compute the error and slow ratios over 5 m, 30 m,
1 h and 6 h. Grafana's **API SLOs** dashboard shows both SLIs, p50/p95/p99, pool use and pool wait.

## Alerts: multi-window burn rates

An alert fires on how fast the error budget is being spent, not on a raw threshold
(Google SRE Workbook, "Alerting on SLOs"). A burn rate of 1 spends exactly the budget in 30 days.

| Alert | Fires when | Budget spent | Severity |
|---|---|---|---|
| `ApiAvailabilityFastBurn` | 5xx ratio > 14.4 × 0.1% over 1 h **and** 5 m | 2% in 1 hour | page |
| `ApiAvailabilitySlowBurn` | 5xx ratio > 6 × 0.1% over 6 h **and** 30 m | 5% in 6 hours | ticket |
| `ApiLatencyFastBurn` | slow ratio > 14.4 × 5% over 1 h **and** 5 m | 2% in 1 hour | page |
| `ApiLatencySlowBurn` | slow ratio > 6 × 5% over 6 h **and** 30 m | 5% in 6 hours | ticket |
| `ApiDown` | Prometheus cannot scrape the API for 2 minutes | | page |
| `DbPoolExhausted` | any request got 503 from the pool in 5 minutes | | ticket |

The long window keeps one bad minute from paging; the short window makes the alert clear soon after
the problem stops. Every alert links to its section of `docs/runbook.md`.

The rules are unit-tested with `promtool test rules prometheus/slo_rules_test.yml` (run in CI): 5% of
requests failing fires the fast-burn page, 0.1% (inside the budget) does not, all requests slower than
200 ms fires the latency page, and pool rejections and a down target fire their alerts.

## Latency analysis: where the time goes under load

**Setup.** One API process (1 uvicorn worker, pool of 10) on a 2-vCPU machine, PostgreSQL and the load
generator on the same machine, 500,000 simulated alerts. 20 concurrent clients each page through
`GET /v1/alerts?limit=50` by following `next_cursor`, 2,000 requests per run. Client-side latency comes
from the load generator; server-side numbers come from the API's own `/metrics`.

**Findings (median of 4 runs).**

| | Value |
|---|---|
| Throughput | 186 requests/s |
| Client p50 / p95 | 105 ms / 176 ms |
| Server time per request (mean, from the histogram) | 60 ms |
| ...of which waiting for a DB connection (mean) | 28 ms |
| The keyset query itself | about 1.3 ms at the time (0.8 ms after the change below; docs/benchmark.md) |

1. The database is not the bottleneck: the query is about 1 ms of a 105 ms request.
2. **Little's law** explains the client p50: 20 requests in flight ÷ 186 requests/s = 107 ms. Requests
   spend most of their time queueing, first for the event loop and then for a DB connection, behind a
   process that can only do about 186 requests' worth of CPU work per second.
3. So the lever is CPU per request. A profile of 200 requests (`cProfile`) showed the largest single cost in
   our code path was building result rows: psycopg2's `RealDictCursor` sets every column with a
   Python-level `__setitem__` (214,200 calls for 200 pages of 51 rows × 21 columns), about 1.5 ms per request.

**Change.** `repository.list_alerts` now fetches plain tuples and builds each row with one
`dict(zip(columns, row))` (`dict_rows()`); the response is identical and the API tests pass unchanged.

**Result (median of 3 runs after vs 4 before, same machine and data).**

| | Before | After | Change |
|---|---|---|---|
| Throughput | 186 req/s | 216 req/s | **+16%** |
| Client p50 | 105 ms | 89 ms | −15% |
| Client p95 | 176 ms | 154 ms | **−13%** |
| Server time per request | 60 ms | 51 ms | −15% |
| DB connection wait | 28 ms | 23 ms | −16% |

**What did not help.** Running 2 uvicorn workers gave 191 req/s (one run): on 2 vCPUs the workers,
PostgreSQL and the load generator already use every core, so a second process only adds contention.
On a larger machine, more workers (each with its own pool, sized against PostgreSQL's
`max_connections`) is the next step; the pool-wait histogram shows when the pool, rather than CPU, is
the limit.

**Caveats.** Simulated data, one machine, client on the same host. The absolute numbers depend on the
hardware; the method (client latency vs server histogram vs pool wait, then a profile) carries over.

Reproduce: start the stack, run `scripts/benchmark.py` for the latency numbers, and read
`http_request_duration_seconds` and `db_pool_wait_seconds` from `GET /metrics` (or the **API SLOs**
dashboard) while it runs.
