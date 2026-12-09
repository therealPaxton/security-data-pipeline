"""The demo tool's GEM manual: which alarms, events and data values it offers.

On a real fab floor this information comes from the vendor's GEM documentation.
The simulator implements it; the host uses it to decide what to subscribe to.
IDs start at 2000 because secsgem reserves lower IDs for built-in variables.
"""

from __future__ import annotations

from dataclasses import dataclass

# Data values the tool can attach to event reports (DVID -> name).
DATA_VALUES = {
    2001: "ChamberTemp",   # degrees C, float
    2002: "WaferId",       # string
    2003: "RecipeId",      # string
}

# Collection events (CEID -> name, DVIDs reported with it).
COLLECTION_EVENTS = {
    3001: ("ProcessStarted", [2002, 2003]),
    3002: ("ProcessCompleted", [2001, 2002, 2003]),
    3010: ("AlarmSet", [2001]),
    3011: ("AlarmCleared", [2001]),
}


@dataclass(frozen=True)
class AlarmDef:
    alid: int
    name: str
    text: str
    alcd: int  # SEMI E5 category, see model.ALCD_CATEGORIES


ALARMS = {
    5001: AlarmDef(5001, "ParticleCountHigh", "Particle count above warning limit", 3),  # parameter control warning
    5002: AlarmDef(5002, "VacuumFault", "Chamber vacuum lost", 5),                       # irrecoverable error
    5003: AlarmDef(5003, "ChamberOverTemp", "Chamber temperature above limit", 2),       # equipment safety
    5004: AlarmDef(5004, "LoadPortDoorOpen", "Load port door open", 7),                  # attention flags
}

ALARM_NAMES = {a.alid: a.name for a in ALARMS.values()}
EVENT_NAMES = {ceid: name for ceid, (name, _) in COLLECTION_EVENTS.items()}
