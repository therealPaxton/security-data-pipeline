"""A simulated process tool that speaks SECS/GEM as the "equipment" side.

It listens on a TCP port (HSMS passive mode), like a real tool waiting for the
factory host to connect, and plays a scenario: process some wafers, raise and
clear alarms. Run it with:  python -m secpipe.equipment sim --port 5000
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass

import secsgem.common
import secsgem.gem
import secsgem.hsms
from secsgem.secs.variables import F4, String

from . import catalog

log = logging.getLogger(__name__)


def safe_disable(handler, timeout_s: float = 5.0) -> bool:
    """Disable a secsgem handler without risking a hang.

    secsgem 0.3's TCP server can wait forever in disable() when the peer has just
    disconnected and the library is restarting its listener thread. Run disable()
    on a daemon thread and give up after timeout_s; the process can still exit.
    Returns True if disable() finished in time.
    """
    import threading

    worker = threading.Thread(target=handler.disable, daemon=True, name="secsgem-disable")
    worker.start()
    worker.join(timeout_s)
    if worker.is_alive():
        log.warning("secsgem disable() did not finish within %.1fs; continuing shutdown", timeout_s)
        return False
    return True


class SimulatedTool(secsgem.gem.GemEquipmentHandler):
    """Defines the tool's data values, collection events and alarms from the catalog."""

    def __init__(self, port: int, address: str = "0.0.0.0", device_id: int = 0):
        settings = secsgem.hsms.HsmsSettings(
            address=address, port=port, session_id=device_id,
            connect_mode=secsgem.hsms.HsmsConnectMode.PASSIVE,
            device_type=secsgem.common.DeviceType.EQUIPMENT,
        )
        super().__init__(settings)
        value_types = {2001: F4, 2002: String, 2003: String}
        for dvid, name in catalog.DATA_VALUES.items():
            self.data_values[dvid] = secsgem.gem.DataValue(dvid, name, value_types[dvid], use_callback=False)
        self.data_values[2001].value = 25.0
        self.data_values[2002].value = ""
        self.data_values[2003].value = ""
        for ceid, (name, dvids) in catalog.COLLECTION_EVENTS.items():
            self.collection_events[ceid] = secsgem.gem.CollectionEvent(ceid, name, dvids)
        for a in catalog.ALARMS.values():
            self.alarms[a.alid] = secsgem.gem.Alarm(a.alid, a.name, a.text, a.alcd, 3010, 3011)

    # --- actions a scenario can take -------------------------------------------------

    def process_wafer(self, wafer_id: str, recipe: str, temp_c: float) -> None:
        self.data_values[2002].value = wafer_id
        self.data_values[2003].value = recipe
        self.data_values[2001].value = temp_c
        self.trigger_collection_events([3001])
        self.trigger_collection_events([3002])

    def raise_alarm(self, alid: int, temp_c: float | None = None) -> None:
        if temp_c is not None:
            self.data_values[2001].value = temp_c
        self.set_alarm(alid)  # sends S5F1 with the "set" bit, then CE AlarmSet

    def clear(self, alid: int) -> None:
        self.clear_alarm(alid)  # sends S5F1 without the "set" bit, then CE AlarmCleared


@dataclass(frozen=True)
class Step:
    action: str  # process | alarm | clear | sleep
    arg: object = None
    temp_c: float | None = None


# The demo story: two good wafers, a flapping particle alarm, then a vacuum fault.
DEMO_SCENARIO = [
    Step("process", ("W-0001", "ETCH-A"), 61.5),
    Step("process", ("W-0002", "ETCH-A"), 62.0),
    Step("alarm", 5001), Step("clear", 5001),
    Step("alarm", 5001), Step("clear", 5001),
    Step("alarm", 5001), Step("clear", 5001),
    Step("alarm", 5004), Step("clear", 5004),
    Step("alarm", 5002, 63.4),
]


def run_scenario(tool: SimulatedTool, steps: list[Step], pause_s: float = 0.2) -> None:
    for step in steps:
        if step.action == "process":
            wafer, recipe = step.arg
            tool.process_wafer(wafer, recipe, step.temp_c or 60.0)
        elif step.action == "alarm":
            tool.raise_alarm(step.arg, step.temp_c)
        elif step.action == "clear":
            tool.clear(step.arg)
        elif step.action == "sleep":
            time.sleep(float(step.arg))
        else:
            raise ValueError(f"unknown step {step.action}")
        time.sleep(pause_s)
