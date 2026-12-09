from datetime import datetime, timezone

import pytest

from secpipe.equipment.model import CRITICAL_CATEGORIES, alarm_event, collection_event, decode_alcd

T = datetime(2027, 6, 1, 8, 0, tzinfo=timezone.utc)


@pytest.mark.parametrize("alcd,expected", [
    (0x82, (True, "equipment_safety")),    # set bit + category 2
    (0x02, (False, "equipment_safety")),   # cleared
    (0x85, (True, "irrecoverable_error")),
    (0x03, (False, "parameter_control_warning")),
    (0x7F, (False, "unknown")),
])
def test_decode_alcd(alcd, expected):
    assert decode_alcd(alcd) == expected


def test_alarm_event_from_s5f1_fields():
    e = alarm_event("ETCH-01", 5002, 0x85, "Chamber vacuum lost", T, {5002: "VacuumFault"})
    assert (e.event_type, e.code, e.name, e.category) == ("alarm_set", 5002, "VacuumFault", "irrecoverable_error")
    assert e.category in CRITICAL_CATEGORIES
    assert e.data == {"text": "Chamber vacuum lost", "alcd": 0x85}


def test_unknown_ids_get_readable_names():
    assert alarm_event("ETCH-01", 9999, 0x83, "x", T).name == "ALID 9999"
    assert collection_event("ETCH-01", 4242, {}, T).name == "CEID 4242"


def test_hash_is_stable_and_distinguishes_events():
    a = collection_event("ETCH-01", 3002, {"WaferId": "W-1", "ChamberTemp": 61.5}, T)
    b = collection_event("ETCH-01", 3002, {"ChamberTemp": 61.5, "WaferId": "W-1"}, T)  # same data, other order
    c = collection_event("ETCH-02", 3002, {"WaferId": "W-1", "ChamberTemp": 61.5}, T)
    assert a.event_hash == b.event_hash != c.event_hash
