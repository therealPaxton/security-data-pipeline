"""BlockingPool: requests beyond the pool size wait instead of failing."""

import threading
import time

import pytest

from secpipe.api.pool import BlockingPool, PoolTimeout


class FakePool:
    """Stands in for ThreadedConnectionPool, which raises once maxconn are out."""

    def __init__(self, maxconn):
        self.maxconn, self.out, self.peak = maxconn, 0, 0
        self.lock = threading.Lock()

    def getconn(self):
        with self.lock:
            if self.out >= self.maxconn:
                raise RuntimeError("connection pool exhausted")
            self.out += 1
            self.peak = max(self.peak, self.out)
            return object()

    def putconn(self, conn):
        with self.lock:
            self.out -= 1

    def closeall(self):
        pass


def test_burst_larger_than_pool_waits_and_all_succeed():
    fake = FakePool(maxconn=3)
    pool = BlockingPool(1, 3, "unused", timeout=5, pool=fake)
    errors = []

    def request():
        try:
            conn = pool.getconn()
            time.sleep(0.02)  # a short query
            pool.putconn(conn)
        except Exception as exc:  # pragma: no cover - would fail the test
            errors.append(exc)

    threads = [threading.Thread(target=request) for _ in range(30)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert fake.peak == 3  # never more connections out than the pool holds
    assert fake.out == 0


def test_times_out_when_every_connection_stays_busy():
    pool = BlockingPool(1, 1, "unused", timeout=0.05, pool=FakePool(maxconn=1))
    held = pool.getconn()
    with pytest.raises(PoolTimeout):
        pool.getconn()
    pool.putconn(held)
    pool.putconn(pool.getconn())  # the slot is usable again


def test_failed_getconn_gives_the_slot_back():
    class Broken(FakePool):
        def getconn(self):
            raise OSError("database down")

    pool = BlockingPool(1, 1, "unused", timeout=0.05, pool=Broken(maxconn=1))
    for _ in range(3):  # without releasing the slot, the 2nd call would time out instead
        with pytest.raises(OSError):
            pool.getconn()
