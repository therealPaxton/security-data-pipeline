"""Equipment events: what the host stores for every message a tool sends.

SECS/GEM in one paragraph: a tool ("equipment") and the factory system ("host")
exchange numbered messages called Stream/Function pairs. Two matter here:

* S5F1 Alarm Report: the tool says alarm ALID was set or cleared. Its ALCD byte
  carries a category in the low 7 bits and "set" in the top bit (0x80).
* S6F11 Event Report: the tool says collection event CEID happened (e.g. a
  process finished) and attaches the data values the host subscribed to.

This module turns both into one flat EquipmentEvent. It has no network code,
so it is easy to unit-test.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

ALARM_SET_BIT = 0x80

# SEMI E5 ALCD categories (low 7 bits of the alarm code byte).
ALCD_CATEGORIES = {
    1: "personal_safety",
    2: "equipment_safety",
    3: "parameter_control_warning",
    4: "parameter_control_error",
    5: "irrecoverable_error",
    6: "equipment_status_warning",
    7: "attention_flags",
    8: "data_integrity",
}

# Categories that need a person immediately: one occurrence is enough for a critical alert.
CRITICAL_CATEGORIES = frozenset({"personal_safety", "equipment_safety", "irrecoverable_error"})


@dataclass(frozen=True)
class EquipmentEvent:
    event_time: datetime
    equipment_id: str
    event_type: str  # alarm_set | alarm_cleared | collection_event
    code: int  # ALID for alarms, CEID for collection events
    name: str
    category: str | None = None
    data: dict[str, Any] = field(default_factory=dict)

    @property
    def event_hash(self) -> str:
        payload = json.dumps(
            [self.event_time.isoformat(), self.equipment_id, self.event_type, self.code, self.data],
            sort_keys=True, default=str,
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def decode_alcd(alcd: int) -> tuple[bool, str]:
    """Split an ALCD byte into (is_set, category name)."""
    is_set = bool(alcd & ALARM_SET_BIT)
    category = ALCD_CATEGORIES.get(alcd & 0x7F, "unknown")
    return is_set, category


def alarm_event(equipment_id: str, alid: int, alcd: int, text: str, received_at: datetime,
                names: dict[int, str] | None = None) -> EquipmentEvent:
    is_set, category = decode_alcd(alcd)
    return EquipmentEvent(
        event_time=received_at,
        equipment_id=equipment_id,
        event_type="alarm_set" if is_set else "alarm_cleared",
        code=int(alid),
        name=(names or {}).get(int(alid), f"ALID {alid}"),
        category=category,
        data={"text": text, "alcd": int(alcd)},
    )


def collection_event(equipment_id: str, ceid: int, values: dict[str, Any], received_at: datetime,
                     names: dict[int, str] | None = None) -> EquipmentEvent:
    return EquipmentEvent(
        event_time=received_at,
        equipment_id=equipment_id,
        event_type="collection_event",
        code=int(ceid),
        name=(names or {}).get(int(ceid), f"CEID {ceid}"),
        data=values,
    )
