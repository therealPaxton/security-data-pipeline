"""Hourly security pipeline: (demo data) -> ingest -> detect -> enrich."""

from __future__ import annotations

import os
from datetime import datetime, timedelta

from airflow.decorators import dag, task
from airflow.operators.empty import EmptyOperator

from secpipe import pipeline
from secpipe.config import Settings

DEMO_MODE = os.getenv("GENERATE_SAMPLE_DATA", "false").lower() == "true"


@dag(
    dag_id="security_threat_detection_pipeline",
    description="SSH auth + Falco runtime ETL with brute-force detection and threat-intel enrichment",
    schedule="@hourly",
    start_date=datetime(2026, 12, 1),
    catchup=False,
    max_active_runs=1,
    default_args={"owner": "bo-yan_chen", "retries": 2, "retry_delay": timedelta(minutes=2)},
    tags=["security", "data-engineering"],
)
def security_pipeline():
    if DEMO_MODE:
        @task
        def generate_sample_data() -> list[str]:
            from generate_sample_logs import generate  # scripts/ is on PYTHONPATH in Docker

            return [str(p) for p in generate(Settings.from_env().incoming_dir)]

        start = generate_sample_data()
    else:
        start = EmptyOperator(task_id="start")

    @task
    def ingest() -> dict:
        return pipeline.ingest(Settings.from_env())

    @task
    def detect() -> dict:
        return pipeline.detect(Settings.from_env())

    @task
    def enrich() -> dict:
        return pipeline.enrich(Settings.from_env())

    start >> ingest() >> detect() >> enrich()


security_pipeline()
