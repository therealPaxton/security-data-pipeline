"""Prometheus metrics for the API, served at GET /metrics.

Each app gets its own registry (tests create many apps in one process).

  http_requests_total{method,route,status}      counter    traffic and errors (availability SLI)
  http_request_duration_seconds{method,route}   histogram  latency (latency SLI)
  db_pool_wait_seconds                          histogram  time a request waits for a DB connection
  db_pool_in_use / db_pool_size                 gauges     connections checked out / pool capacity
  db_pool_timeouts_total                        counter    requests answered 503 because the pool stayed full
  ingested_events_total{kind,outcome}           counter    lines pushed through POST /v1/ingest

`route` is the path template ("/v1/alerts/{alert_id}"), never the raw path, so an
attacker cannot create unbounded label values by requesting random URLs.
"""

from __future__ import annotations

import time

from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Gauge, Histogram, generate_latest
from starlette.requests import Request
from starlette.responses import Response

# Finer buckets below 100 ms, where a healthy page of alerts lands; the 200 ms SLO
# threshold is a bucket edge so the SLI can be computed exactly.
LATENCY_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.15, 0.2, 0.3, 0.5, 1.0, 2.5, 5.0)
POOL_WAIT_BUCKETS = (0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.2, 0.5, 1.0, 5.0)


class ApiMetrics:
    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        r = self.registry
        self.requests = Counter("http_requests_total", "HTTP requests handled",
                                ["method", "route", "status"], registry=r)
        self.latency = Histogram("http_request_duration_seconds", "Time to handle an HTTP request",
                                 ["method", "route"], buckets=LATENCY_BUCKETS, registry=r)
        self.pool_wait = Histogram("db_pool_wait_seconds", "Time spent waiting for a pooled DB connection",
                                   buckets=POOL_WAIT_BUCKETS, registry=r)
        self.pool_in_use = Gauge("db_pool_in_use", "DB connections currently checked out", registry=r)
        self.pool_size = Gauge("db_pool_size", "DB connections the pool may hold", registry=r)
        self.pool_timeouts = Counter("db_pool_timeouts_total", "Requests rejected because no DB connection freed up",
                                     registry=r)
        self.ingested = Counter("ingested_events_total", "Log lines received through the ingest API",
                                ["kind", "outcome"], registry=r)

    def watch_pool(self, pool) -> None:
        self.pool_size.set(pool.maxconn)
        self.pool_in_use.set_function(lambda: pool.in_use)
        pool.observe_wait = self.pool_wait.observe

    async def middleware(self, request: Request, call_next):
        start = time.perf_counter()
        status = 500  # an exception that escapes the app becomes a 500
        try:
            response = await call_next(request)
            status = response.status_code
            return response
        finally:
            route = request.scope.get("route")
            template = getattr(route, "path", "unmatched")
            elapsed = time.perf_counter() - start
            self.requests.labels(request.method, template, str(status)).inc()
            self.latency.labels(request.method, template).observe(elapsed)

    def response(self) -> Response:
        return Response(generate_latest(self.registry), media_type=CONTENT_TYPE_LATEST)
