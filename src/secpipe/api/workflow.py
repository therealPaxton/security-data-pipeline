"""Alert triage state machine. Pure logic, no I/O."""

from __future__ import annotations

from typing import Literal

Status = Literal["open", "acknowledged", "resolved", "false_positive"]

ALLOWED: dict[str, frozenset[str]] = {
    "open": frozenset({"acknowledged", "resolved", "false_positive"}),
    "acknowledged": frozenset({"open", "resolved", "false_positive"}),
    "resolved": frozenset({"open"}),          # reopen
    "false_positive": frozenset({"open"}),    # reopen
}

CLOSED = frozenset({"resolved", "false_positive"})


class InvalidTransition(ValueError):
    pass


def check_transition(current: str, target: str) -> None:
    if target == current:
        raise InvalidTransition(f"alert is already {current}")
    if target not in ALLOWED.get(current, frozenset()):
        allowed = ", ".join(sorted(ALLOWED.get(current, ()))) or "none"
        raise InvalidTransition(f"cannot move from {current} to {target} (allowed: {allowed})")
