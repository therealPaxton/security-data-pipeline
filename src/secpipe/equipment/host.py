"""The factory-side SECS/GEM host: connects to a tool and records what it reports.

Flow:
  1. Connect to the tool over HSMS (active mode) and wait until GEM says COMMUNICATING.
  2. Enable the tool's alarms (S5F3) and subscribe to collection events (S2F33/35/37).
  3. For every S5F1 alarm and S6F11 event report, build an EquipmentEvent and hand it
     to a sink. DbSink stores it and, for a new alarm, runs alarm detection at once.

  4. supervise() watches the HSMS link. When it drops (the tool restarts, the network
     blips), it returns and the process exits, so Docker restarts the host with a clean
     session that runs steps 1-2 again. Recovering in-process is not reliable with
     secsgem 0.3: the old handler keeps GEM state COMMUNICATING (the next handshake
     raises WrongSourceStateError), its disable() can hang, and its connection thread
     can reconnect and take the tool's only HSMS session. A restarted tool has also
     forgotten which alarms were enabled, so without a fresh setup alarms are lost.

Run it with:  python -m secpipe.equipment host --address 127.0.0.1 --port 5000
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta, timezone
from typing import Callable

import psycopg2
import secsgem.common
import secsgem.gem
import secsgem.hsms
from psycopg2.extras import Json
from secsgem.hsms.connection_state_machine import ConnectionState

from .. import db, detection
from . import catalog
from .model import EquipmentEvent, alarm_event, collection_event

log = logging.getLogger(__name__)

Sink = Callable[[EquipmentEvent], None]


def _plain(value):
    """secsgem hands back typed SECS values; unwrap them to plain Python."""
    return value.get() if hasattr(value, "get") else value


class EquipmentHost:
    def __init__(self, equipment_id: str, address: str, port: int, sink: Sink, device_id: int = 0):
        self.equipment_id = equipment_id
        self.sink = sink
        self.ready = threading.Event()  # set once alarms are enabled and events subscribed
        settings = secsgem.hsms.HsmsSettings(
            address=address, port=port, session_id=device_id,
            connect_mode=secsgem.hsms.HsmsConnectMode.ACTIVE,
            device_type=secsgem.common.DeviceType.HOST,
        )
        self.handler = secsgem.gem.GemHostHandler(settings)
        self.handler.events.alarm_received += self._on_alarm
        self.handler.events.collection_event_received += self._on_event

    def link_up(self) -> bool:
        """True while the HSMS connection is selected (the GEM state is not reliable here)."""
        return self.handler.protocol.connection_state.current == ConnectionState.CONNECTED_SELECTED

    def start(self, timeout_s: float = 30) -> None:
        self.handler.enable()
        if not self.handler.waitfor_communicating(timeout_s):
            self.handler.disable()
            raise TimeoutError(f"{self.equipment_id}: GEM link not established within {timeout_s}s")
        for alid in catalog.ALARMS:
            self.handler.enable_alarm(alid)
        for ceid, (_, dvids) in catalog.COLLECTION_EVENTS.items():
            self.handler.subscribe_collection_event(ceid, dvids)
        log.info("%s: communicating, %d alarms enabled, %d events subscribed",
                 self.equipment_id, len(catalog.ALARMS), len(catalog.COLLECTION_EVENTS))

    def stop(self) -> None:
        from .simulator import safe_disable  # same secsgem shutdown race applies to the host

        safe_disable(self.handler)

    def supervise(self, stop: threading.Event, poll_s: float = 1.0, timeout_s: float = 30) -> bool:
        """Connect, then watch the link until `stop` is set.

        Returns True if the link was lost (the caller should exit and be restarted),
        False if `stop` was set.
        """
        while not stop.is_set():
            try:
                self.start(timeout_s)
                self.ready.set()
                break
            except TimeoutError as exc:  # the tool is not reachable yet
                log.warning("%s; retrying", exc)
            except Exception:  # the link failed half-way through setup: start over cleanly
                log.exception("%s: setup failed; exiting so the host restarts with a clean session",
                              self.equipment_id)
                return True
        while not stop.wait(poll_s):
            if not self.link_up():
                log.error("%s: HSMS link lost; exiting so the host restarts with a clean session",
                          self.equipment_id)
                return True
        return False

    # secsgem calls these on its own threads -------------------------------------------

    def _on_alarm(self, data: dict) -> None:
        event = alarm_event(self.equipment_id, _plain(data["alid"]), _plain(data["code"]),
                            str(_plain(data["text"])), datetime.now(timezone.utc), catalog.ALARM_NAMES)
        self._emit(event)

    def _on_event(self, data: dict) -> None:
        values = {catalog.DATA_VALUES.get(_plain(v["dvid"]), str(_plain(v["dvid"]))): _plain(v["value"])
                  for v in data["values"]}
        event = collection_event(self.equipment_id, _plain(data["ceid"]), values,
                                 datetime.now(timezone.utc), catalog.EVENT_NAMES)
        self._emit(event)

    def _emit(self, event: EquipmentEvent) -> None:
        try:
            self.sink(event)
        except Exception:  # a storage problem must never break the GEM link
            log.exception("%s: failed to store %s %s", self.equipment_id, event.event_type, event.code)


def insert_equipment_events(conn, events: list[EquipmentEvent]) -> int:
    with conn.cursor() as cur:
        inserted = 0
        for e in events:
            cur.execute(
                """INSERT INTO equipment_events (event_time, equipment_id, event_type, code, name, category, data, event_hash)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                   ON CONFLICT (event_hash) DO NOTHING""",
                (e.event_time, e.equipment_id, e.event_type, e.code, e.name, e.category, Json(e.data), e.event_hash),
            )
            inserted += cur.rowcount
    return inserted


class DbSink:
    """Stores events; a new alarm triggers alarm detection right away (event-driven)."""

    def __init__(self, database_url: str, storm_threshold: int = 3, lookback_hours: int = 24):
        self.conn = psycopg2.connect(database_url)
        db.apply_schema(self.conn)
        self.conn.commit()
        self.lock = threading.Lock()  # secsgem may call back from several threads
        self.storm_threshold = storm_threshold
        self.lookback = timedelta(hours=lookback_hours)

    def __call__(self, event: EquipmentEvent) -> None:
        with self.lock:
            try:
                insert_equipment_events(self.conn, [event])
                if event.event_type == "alarm_set":
                    detection.detect_equipment_alarms(
                        self.conn, datetime.now(timezone.utc) - self.lookback, self.storm_threshold)
                self.conn.commit()
            except Exception:
                self.conn.rollback()
                raise

    def close(self) -> None:
        self.conn.close()
