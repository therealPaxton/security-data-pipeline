# Benchmark results

Measured 2026-12-10 on simulated data: one machine (x86_64, 2 vCPU), PostgreSQL 16.15,
Python 3.13.18, everything on localhost. Numbers will differ on other hardware;
rerun `scripts/benchmark.py` to reproduce them.

| What | Result |
| --- | --- |
| ETL: parse + load 1,000,000 OpenSSH events (10 files) | 48.2 s, **20,739 events/s** |
| Idempotency: same files re-ingested 3 times | new rows per re-run: 0, 0, 0; table stays at 1,000,000 rows |
| Brute-force detection over 1,000,000 events (14,166 alerts) | **2,118 ms** with the composite index, over 300 s without (stopped at the cap; over 142x) |
| Page of 50 alerts at row 250,000 of 500,000 | keyset **0.83 ms** vs OFFSET 246.7 ms (**296x faster**); first page 0.75 ms |
| API `GET /v1/alerts` (2,000 requests, 20 concurrent, 1 worker) | p50 86.6 ms, **p95 142.0 ms**, p99 178.7 ms, 223 req/s, 0 errors |
| API `GET /v1/alerts`, one client at a time (300 requests) | p50 4.6 ms, **p95 9.1 ms** |

Method notes:
* Load time covers reading and parsing the files plus the batched `INSERT ... ON CONFLICT DO NOTHING`,
  one commit per file.
* Each detection timing is the median of 5 runs, rolled back so the alert table is unchanged.
* Keyset and OFFSET return the same 50 rows (checked before timing); medians of 9 runs.
* API latency is measured from the client, with each simulated client following `next_cursor`.
  The load is twice the API's database pool (10 connections), so requests also queue for a connection.

## PySpark job on the same data

Measured 2026-12-09 with `scripts/benchmark_spark.py`: the same 1,000,000 simulated SSH events,
Spark 4.3.0 in local mode with 2 cores (`local[2]`), Java 21, same 2-vCPU machine.

| What | Result |
| --- | --- |
| Session start (JVM) | 5.4 s |
| Validate + transform + dedupe + write Parquet: 1,000,000 events | 28.8 s, **34,764 events/s** |
| Storage: raw text vs Parquet (snappy, partitioned by day) | 102 MB -> **67 MB** |
| Brute-force detection (14,166 alerts), first run / warm | 3.8 s / **2.4 s** |
| Hourly failed-login mart (24,480 rows) | 1.0 s |

Both engines find the **same 14,166 alerts** on this data (checked alert by alert: entity, severity,
window, event count, peak failures), and `tests/test_spark_jobs.py` checks the same on three random
datasets in CI.

How to read it: on 2 cores the two are close. PostgreSQL detection takes 2.1 s and Spark 2.4 s warm,
and the Postgres load includes index maintenance that the Parquet write does not. What Spark adds is
that the same code runs on a cluster: more executors split the per-IP windows, while PostgreSQL stays
one machine. For this project's volume PostgreSQL is the right system of record; the Spark job is the
path for history too large to keep there.
