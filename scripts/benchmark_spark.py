"""Time the PySpark job on the same simulated data as scripts/benchmark.py (1M SSH events).

  PYTHONPATH=src python scripts/benchmark_spark.py --events 1000000 --master "local[2]"
"""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from benchmark import write_logs  # noqa: E402  same generator as the Postgres benchmark

from secpipe.spark_jobs import detect_brute_force, hourly_failed_logins, ingest, session  # noqa: E402


def timed(fn):
    start = time.perf_counter()
    result = fn()
    return result, time.perf_counter() - start


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--events", type=int, default=1_000_000)
    parser.add_argument("--files", type=int, default=10)
    parser.add_argument("--master", default="local[2]")
    args = parser.parse_args()

    now = datetime.now(timezone.utc).replace(microsecond=0)
    work = Path(tempfile.mkdtemp(prefix="secpipe-spark-bench-"))
    try:
        raw, lake = work / "raw", str(work / "lake")
        raw.mkdir()
        write_logs(raw, args.events, args.files, now)

        spark, startup = timed(lambda: session("secpipe-bench", master=args.master))
        summary, load_s = timed(lambda: ingest(spark, str(raw), lake, now))
        events = spark.read.parquet(f"{lake}/auth_events").cache()
        events.count()
        since = now - timedelta(hours=25)
        n_alerts, detect_s = timed(lambda: detect_brute_force(events, since, 10, 5).count())
        _, detect_warm_s = timed(lambda: detect_brute_force(events, since, 10, 5).count())
        n_hours, mart_s = timed(lambda: hourly_failed_logins(events).count())
        parquet_mb = sum(f.stat().st_size for f in Path(lake, "auth_events").rglob("*.parquet")) / 1e6
        raw_mb = sum(f.stat().st_size for f in raw.iterdir()) / 1e6
        spark.stop()
    finally:
        shutil.rmtree(work, ignore_errors=True)

    print(f"""## PySpark job ({args.master}, {os.cpu_count()} vCPU, {platform.machine()}, Spark {spark.version})

| What | Result |
| --- | --- |
| Session start (JVM) | {startup:.1f} s |
| Validate + transform + dedupe + write Parquet: {summary.parsed:,} events | {load_s:.1f} s, \
**{summary.parsed / load_s:,.0f} events/s**; {summary.rejected:,} rejected, {summary.duplicates:,} duplicates |
| Storage: raw text vs Parquet (snappy) | {raw_mb:.0f} MB -> **{parquet_mb:.0f} MB** |
| Brute-force detection ({n_alerts:,} alerts), first run / warm | {detect_s:.1f} s / **{detect_warm_s:.1f} s** |
| Hourly failed-login mart ({n_hours:,} rows) | {mart_s:.1f} s |
""")


if __name__ == "__main__":
    main()
