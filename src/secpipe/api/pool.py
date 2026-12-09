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

import threading

from psycopg2.extensions import connection as PgConnection
from psycopg2.pool import ThreadedConnectionPool


class PoolTimeout(Exception):
    """No connection became free within the timeout."""


class BlockingPool:
    def __init__(self, minconn: int, maxconn: int, dsn: str, timeout: float = 5.0, pool=None):
        self._pool = pool if pool is not None else ThreadedConnectionPool(minconn, maxconn, dsn)
        self._slots = threading.BoundedSemaphore(maxconn)
        self.maxconn = maxconn
        self.timeout = timeout

    def getconn(self) -> PgConnection:
        if not self._slots.acquire(timeout=self.timeout):
            raise PoolTimeout(f"no database connection free within {self.timeout:g}s")
        try:
            return self._pool.getconn()
        except Exception:
            self._slots.release()
            raise

    def putconn(self, conn: PgConnection) -> None:
        try:
            self._pool.putconn(conn)
        finally:
            self._slots.release()

    def closeall(self) -> None:
        self._pool.closeall()
