# Benchmark results

Measured 2026-12-09 on simulated data: one machine (x86_64, 2 vCPU), PostgreSQL 16.15,
Python 3.13.18, everything on localhost. Numbers will differ on other hardware;
rerun `scripts/benchmark.py` to reproduce them.

| What | Result |
| --- | --- |
| ETL: parse + load 1,000,000 OpenSSH events (10 files) | 48.0 s, **20,840 events/s** |
| Idempotency: same files re-ingested 3 times | new rows per re-run: 0, 0, 0; table stays at 1,000,000 rows |
| Brute-force detection over 1,000,000 events (14,166 alerts) | **2,076 ms** with the composite index, over 300 s without (stopped at the cap; over 144x) |
| Page of 50 alerts at row 250,000 of 500,000 | keyset **1.32 ms** vs OFFSET 277.7 ms (**210x faster**); first page 1.70 ms |
| API `GET /v1/alerts` (2,000 requests, 20 concurrent, 1 worker) | p50 120.4 ms, **p95 196.3 ms**, p99 251.5 ms, 166 req/s, 0 errors |
| API `GET /v1/alerts`, one client at a time (300 requests) | p50 5.3 ms, **p95 10.4 ms** |

Method notes:
* Load time covers reading and parsing the files plus the batched `INSERT ... ON CONFLICT DO NOTHING`,
  one commit per file.
* Each detection timing is the median of 5 runs, rolled back so the alert table is unchanged.
* Keyset and OFFSET return the same 50 rows (checked before timing); medians of 9 runs.
* API latency is measured from the client, with each simulated client following `next_cursor`.
  The load is twice the API's database pool (10 connections), so requests also queue for a connection.
