"""Batch processing with PySpark: the same SSH data, at data-lake scale.

The Postgres pipeline is the system of record for alert triage. This job shows the same work
done the way large volumes are handled: on a cluster, over files.

  raw OpenSSH logs (text files)
    -> validate: lines that do not match the sshd format are counted and kept aside, never loaded
    -> transform: typed columns, UTC timestamps (year inferred as in parsers.py), SHA-256 event hash
    -> deduplicate on the event hash (the same hash as the Postgres loader, so both agree)
    -> load: Parquet partitioned by event_date; re-running a day overwrites only that day
    -> analyse: hourly failed-login mart, and SSH brute-force detection with Spark SQL window
       functions implementing exactly the rule in detection.py (tests check both engines agree)

Run:  python -m secpipe.spark_jobs --input data/archive --output data/lake
Needs: pip install -r requirements-spark.txt, and Java 17 or 21.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone

from pyspark.sql import DataFrame, SparkSession, Window
from pyspark.sql import functions as F

from .parsers import SSHD_PATTERN

# Java regex has named groups too, written (?<name>...) instead of Python's (?P<name>...).
# Same pattern as the Python parser, so both reject exactly the same lines.
JAVA_SSHD_PATTERN = SSHD_PATTERN.pattern.replace("(?P<", "(?<")
GROUP = {name: i for name, i in SSHD_PATTERN.groupindex.items()}


def session(app_name: str = "secpipe", master: str = "local[*]") -> SparkSession:
    # Python workers must run the same interpreter as the driver, not whatever `python3` is on PATH.
    os.environ.setdefault("PYSPARK_PYTHON", sys.executable)
    return (
        SparkSession.builder.appName(app_name).master(master)
        .config("spark.sql.session.timeZone", "UTC")
        .config("spark.sql.sources.partitionOverwriteMode", "dynamic")  # overwrite only re-run days
        .config("spark.sql.shuffle.partitions", "8")  # small data; the default 200 is for clusters
        .config("spark.ui.enabled", "false")
        .getOrCreate()
    )


@dataclass
class ParseSummary:
    lines: int
    parsed: int
    rejected: int
    duplicates: int


def parse_auth_lines(lines: DataFrame, reference: datetime | None = None) -> tuple[DataFrame, DataFrame]:
    """`lines` has one string column `value` (as from spark.read.text).

    Returns (events, rejected). `events` has the same columns and event_hash as the Postgres
    auth_events table; `rejected` keeps the lines that failed validation, for inspection.
    """
    reference = reference or datetime.now(timezone.utc)
    ref = reference.astimezone(timezone.utc)

    def grp(name: str):
        return F.regexp_extract("value", JAVA_SSHD_PATTERN, GROUP[name])

    matched = lines.withColumn("valid", F.col("value").rlike(JAVA_SSHD_PATTERN))
    rejected = matched.filter(~F.col("valid")).select("value")

    ts = F.regexp_replace(grp("ts"), " +", " ")  # "Dec  3 07:15:02" -> "Dec 3 07:15:02"

    def at_year(year: int):
        # try_to_timestamp: Spark 4 runs in ANSI mode, where to_timestamp raises on bad input;
        # the regex has already validated the format, so NULL here never reaches the output.
        return F.try_to_timestamp(F.concat(F.lit(f"{year} "), ts), F.lit("yyyy MMM d HH:mm:ss"))

    this_year = at_year(ref.year)
    # Syslog has no year: a timestamp more than a day ahead of the reference is from last year.
    # Literals stay time-zone-aware: PySpark reads a naive datetime as the machine's local time.
    limit = F.lit(ref + timedelta(days=1))
    event_time = F.when(this_year > limit, at_year(ref.year - 1)).otherwise(this_year)

    events = (
        matched.filter("valid")
        .select(
            event_time.alias("event_time"),
            grp("host").alias("host"),
            grp("ip").alias("source_ip"),
            grp("user").alias("username"),
            grp("method").alias("auth_method"),
            F.when(grp("result") == "Accepted", "SUCCESS").otherwise("FAILED").alias("status"),
            (grp("invalid") != "").alias("invalid_user"),
            # parsers._hash("auth", line): sha256 of "auth" + unit separator + the line
            F.sha2(F.concat(F.lit("auth\x1f"), F.col("value")), 256).alias("event_hash"),
        )
        .withColumn("event_date", F.to_date("event_time"))
    )
    return events, rejected


def ingest(spark: SparkSession, input_path: str, output_path: str,
           reference: datetime | None = None) -> ParseSummary:
    """Validate, transform, deduplicate and load raw logs into partitioned Parquet."""
    raw = spark.read.text(input_path)
    events, rejected = parse_auth_lines(raw, reference)
    events.cache()
    parsed = events.count()
    unique = events.dropDuplicates(["event_hash"])
    unique_count = unique.count()
    (unique.repartition("event_date")
           .write.mode("overwrite").partitionBy("event_date")
           .parquet(f"{output_path}/auth_events"))
    rejected_count = rejected.count()
    if rejected_count:
        rejected.write.mode("overwrite").text(f"{output_path}/rejected_auth_lines")
    summary = ParseSummary(lines=parsed + rejected_count, parsed=parsed, rejected=rejected_count,
                           duplicates=parsed - unique_count)
    events.unpersist()
    return summary


def hourly_failed_logins(events: DataFrame) -> DataFrame:
    """Mart for dashboards: failed logins per source IP and hour."""
    return (
        events.filter(F.col("status") == "FAILED")
        .groupBy("source_ip", F.date_trunc("hour", "event_time").alias("hour"))
        .agg(F.count("*").alias("failures"), F.countDistinct("username").alias("distinct_usernames"))
    )


def detect_brute_force(events: DataFrame, since: datetime, threshold: int, window_minutes: int) -> DataFrame:
    """The rule in detection.BRUTE_FORCE_SQL, in Spark.

      1. Split each IP's failed logins into bursts: a gap longer than the window starts a new
         burst (gaps-and-islands: LAG, then a running SUM of burst starts).
      2. Within a burst, count failures in a sliding window (a RANGE frame of window_minutes).
      3. A burst whose busiest window reaches the threshold is an alert; a successful login from
         the same IP during the burst or within one window after it makes it critical.
    """
    window_us = window_minutes * 60 * 1_000_000
    if since.tzinfo is None:
        raise ValueError("since must be time-zone-aware (a naive datetime would be read as local time)")
    since_lit = F.lit(since)

    failures = (events.filter((F.col("status") == "FAILED") & (F.col("event_time") >= since_lit))
                      .withColumn("t_us", F.unix_micros("event_time")))
    by_ip = Window.partitionBy("source_ip").orderBy("t_us")
    gap = F.col("t_us") - F.lag("t_us").over(by_ip)
    bursts = (
        failures
        .withColumn("starts_burst", F.when(gap.isNull() | (gap > window_us), 1).otherwise(0))
        .withColumn("burst_id", F.sum("starts_burst").over(
            by_ip.rowsBetween(Window.unboundedPreceding, Window.currentRow)))
        .withColumn("failures_in_window", F.count("*").over(by_ip.rangeBetween(-window_us, 0)))
    )
    candidates = (
        bursts.groupBy("source_ip", "burst_id")
        .agg(F.min("event_time").alias("window_start"), F.max("event_time").alias("window_end"),
             F.count("*").alias("event_count"), F.max("failures_in_window").alias("peak_failures"),
             F.array_sort(F.collect_set("username")).alias("usernames"),
             F.bool_or("invalid_user").alias("tried_invalid_users"))
        .filter(F.col("peak_failures") >= threshold)
    )
    successes = (events.filter(F.col("status") == "SUCCESS")
                       .select(F.col("source_ip").alias("s_ip"), F.col("event_time").alias("s_time"),
                               F.col("username").alias("s_user")))
    joined = candidates.join(
        successes,
        (candidates.source_ip == successes.s_ip)
        & (successes.s_time >= candidates.window_start)
        & (successes.s_time <= candidates.window_end + F.make_interval(mins=F.lit(window_minutes))),
        "left",
    )
    return (
        joined.groupBy(*[c for c in candidates.columns])
        .agg(F.min("s_time").alias("first_success"), F.min_by("s_user", "s_time").alias("success_user"))
        .select(
            F.lit("ssh_brute_force").alias("alert_type"),
            F.col("source_ip").alias("entity"),
            F.when(F.col("first_success").isNotNull(), "critical").otherwise("high").alias("severity"),
            "window_start", "window_end", "event_count", "peak_failures", "usernames",
            "tried_invalid_users", "first_success", "success_user",
        )
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--input", required=True, help="raw sshd log files (a file, directory or glob)")
    parser.add_argument("--output", required=True, help="lake root; writes auth_events/, marts/, alerts/")
    parser.add_argument("--lookback-hours", type=int, default=24)
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--window-minutes", type=int, default=5)
    parser.add_argument("--master", default="local[*]")
    args = parser.parse_args()

    spark = session(master=args.master)
    summary = ingest(spark, args.input, args.output)
    events = spark.read.parquet(f"{args.output}/auth_events")
    hourly_failed_logins(events).write.mode("overwrite").parquet(f"{args.output}/marts/failed_logins_hourly")
    since = datetime.now(timezone.utc) - timedelta(hours=args.lookback_hours)
    alerts = detect_brute_force(events, since, args.threshold, args.window_minutes)
    alerts.write.mode("overwrite").parquet(f"{args.output}/alerts/ssh_brute_force")
    print(json.dumps({**asdict(summary), "alerts": alerts.count()}))
    spark.stop()


if __name__ == "__main__":
    main()
