"""Simulation tests: a simulated tool and the host talk real SECS/GEM over TCP on localhost.

The first test needs no database: it checks the protocol layer alone. The second
runs the whole chain into PostgreSQL and checks the alerts (needs TEST_DATABASE_URL).
"""

import logging
import socket
import threading
import time
from collections import Counter
from datetime import datetime, timedelta, timezone

import psycopg2
import pytest

from secpipe import detection
from secpipe.equipment.host import DbSink, EquipmentHost
from secpipe.equipment.simulator import DEMO_SCENARIO, SimulatedTool, run_scenario, safe_disable

logging.getLogger("secsgem").setLevel(logging.ERROR)

# DEMO_SCENARIO sends 9 alarm reports (S5F1) and 13 event reports (S6F11):
# 2 wafers x (ProcessStarted + ProcessCompleted) + one AlarmSet/AlarmCleared event per alarm report.
EXPECTED_ALARMS, EXPECTED_EVENTS = 9, 13


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_until(predicate, timeout_s=20.0):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.1)
    return False


@pytest.fixture
def tool():
    port = free_port()
    t = SimulatedTool(port=port, address="127.0.0.1")
    t.enable()
    yield t, port
    safe_disable(t)


def test_gem_link_delivers_alarms_and_event_reports(tool):
    sim, port = tool
    received, lock = [], threading.Lock()

    def sink(event):
        with lock:
            received.append(event)

    host = EquipmentHost("ETCH-01", "127.0.0.1", port, sink)
    host.start(timeout_s=15)
    try:
        run_scenario(sim, DEMO_SCENARIO, pause_s=0.05)
        assert wait_until(lambda: len(received) >= EXPECTED_ALARMS + EXPECTED_EVENTS)
    finally:
        host.stop()

    kinds = Counter((e.event_type, e.name) for e in received)
    assert kinds[("alarm_set", "ParticleCountHigh")] == 3
    assert kinds[("alarm_cleared", "ParticleCountHigh")] == 3
    assert kinds[("alarm_set", "VacuumFault")] == 1
    assert kinds[("collection_event", "ProcessCompleted")] == 2

    vacuum = next(e for e in received if e.name == "VacuumFault")
    assert vacuum.category == "irrecoverable_error"
    assert vacuum.data["text"] == "Chamber vacuum lost"

    completed = sorted((e for e in received if e.name == "ProcessCompleted"), key=lambda e: e.data["WaferId"])
    assert [e.data["WaferId"] for e in completed] == ["W-0001", "W-0002"]
    assert completed[0].data["RecipeId"] == "ETCH-A"
    assert completed[0].data["ChamberTemp"] == pytest.approx(61.5)


@pytest.mark.integration
def test_end_to_end_alarm_detection(tool, pg, pg_url):
    sim, port = tool
    sink = DbSink(pg_url, storm_threshold=3)
    host = EquipmentHost("ETCH-01", "127.0.0.1", port, sink)
    host.start(timeout_s=15)

    def stored():
        with psycopg2.connect(pg_url) as c, c.cursor() as cur:
            cur.execute("SELECT count(*) FROM equipment_events")
            return cur.fetchone()[0]

    try:
        run_scenario(sim, DEMO_SCENARIO, pause_s=0.05)
        assert wait_until(lambda: stored() >= EXPECTED_ALARMS + EXPECTED_EVENTS)
    finally:
        host.stop()
        sink.close()

    with pg.cursor() as cur:
        cur.execute("SELECT entity, severity, event_count, details->>'reason' FROM alerts "
                    "WHERE alert_type = 'equipment_alarm' ORDER BY entity")
        alerts = cur.fetchall()
    assert alerts == [
        ("ETCH-01 / ParticleCountHigh", "high", 3, "alarm_storm"),   # warning, but set 3 times
        ("ETCH-01 / VacuumFault", "critical", 1, "critical_category"),  # irrecoverable: once is enough
    ]  # LoadPortDoorOpen (attention flag, set once) raises nothing

    # The pipeline's batch detection must agree with the real-time one and not duplicate.
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    detection.detect_equipment_alarms(pg, since, 3)
    pg.commit()
    with pg.cursor() as cur:
        cur.execute("SELECT count(*) FROM alerts WHERE alert_type = 'equipment_alarm'")
        assert cur.fetchone()[0] == 2
