"""Factory equipment integration over SECS/GEM (HSMS on TCP).

* model.py     - pure data model and conversions (no network, no secsgem)
* simulator.py - a simulated process tool that speaks GEM as "equipment"
* host.py      - the factory-side "host" that collects alarms and events into PostgreSQL
"""
