"""A connection pool that waits for a free connection instead of failing.

psycopg2's ThreadedConnectionPool raises PoolError ("connection pool
exhausted") the moment more threads ask for a connection than it holds.
FastAPI runs sync endpoints on a thread pool of about 40 threads, so with a
10-connection pool any burst of more than 10 concurrent requests turned into
HTTP 500s (found by scripts/benchmark.py: 30 of 40 concurrent requests failed).

BlockingPool puts a semaphore in front of the pool: a request waits up to
`timeout` seconds for a connection, and only then gives up with PoolTimeout,
which the API turns into 503 + Retry-After so clients back off and retry.
"""

from __future__ import annotations

import logging
import threading
import time

import psycopg2
from psycopg2.extensions import connection as PgConnection
from psycopg2.pool import ThreadedConnectionPool

log = logging.getLogger(__name__)


class PoolTimeout(Exception):
    """No connection became free within the timeout."""


class BlockingPool:
    def __init__(self, minconn: int, maxconn: int, dsn: str, timeout: float = 5.0, pool=None):
        self._pool = pool if pool is not None else ThreadedConnectionPool(minconn, maxconn, dsn)
        self._slots = threading.BoundedSemaphore(maxconn)
        self._lock = threading.Lock()
        self.maxconn = maxconn
        self.timeout = timeout
        self.in_use = 0
        self.observe_wait = None  # optional callback(seconds), set by the metrics module

    def getconn(self) -> PgConnection:
        start = time.perf_counter()
        acquired = self._slots.acquire(timeout=self.timeout)
        if self.observe_wait is not None:
            self.observe_wait(time.perf_counter() - start)
        if not acquired:
            raise PoolTimeout(f"no database connection free within {self.timeout:g}s")
        try:
            conn = self._pool.getconn()
        except Exception:
            self._slots.release()
            raise
        with self._lock:
            self.in_use += 1
        return conn

    def putconn(self, conn: PgConnection) -> None:
        try:
            self._pool.putconn(conn)
        finally:
            with self._lock:
                self.in_use -= 1
            self._slots.release()

    def closeall(self) -> None:
        self._pool.closeall()


def connect_with_retry(make_pool, timeout_s: float = 60.0, first_delay_s: float = 0.5, sleep=time.sleep):
    """Create the pool, retrying while the database is not reachable yet.

    In Docker Compose and Kubernetes the API can start before PostgreSQL accepts connections.
    Crashing then leaves it to the orchestrator's restart backoff (CrashLoopBackOff); waiting here
    makes the pod become ready as soon as the database is, and still fails clearly after timeout_s.
    """
    deadline = time.monotonic() + timeout_s
    delay = first_delay_s
    while True:
        try:
            return make_pool()
        except psycopg2.OperationalError as exc:
            if time.monotonic() + delay > deadline:
                raise
            log.warning("database not reachable yet (%s); retrying in %.1fs", str(exc).strip().splitlines()[0], delay)
            sleep(delay)
            delay = min(delay * 2, 5.0)
