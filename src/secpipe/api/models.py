"""Request and response schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

from .workflow import Status

Severity = Literal["low", "medium", "high", "critical"]
AlertType = Literal["ssh_brute_force", "falco_runtime", "equipment_alarm"]


class ThreatIntel(BaseModel):
    source: str | None = None
    abuse_score: int | None = None
    country: str | None = None
    isp: str | None = None
    is_tor: bool | None = None
    is_proxy: bool | None = None
    is_hosting: bool | None = None


class Alert(BaseModel):
    alert_id: int
    alert_type: str
    entity: str
    severity: Severity
    status: Status
    assignee: str | None
    window_start: datetime
    window_end: datetime
    event_count: int
    details: dict[str, Any]
    intel: ThreatIntel | None = None
    created_at: datetime
    updated_at: datetime
    resolved_at: datetime | None


class AlertPage(BaseModel):
    items: list[Alert]
    next_cursor: str | None = Field(description="Pass as ?cursor= to get the next page; null on the last page")


class HistoryEntry(BaseModel):
    changed_at: datetime
    actor: str
    from_status: str | None
    to_status: str | None
    assignee: str | None
    note: str | None


class AlertDetail(Alert):
    history: list[HistoryEntry]
    related_events: list[dict[str, Any]] = Field(description="Raw events behind the alert, newest first (max 50)")


class AlertUpdate(BaseModel):
    status: Status | None = None
    assignee: str | None = Field(default=None, max_length=100)
    note: str | None = Field(default=None, max_length=2000)

    @model_validator(mode="after")
    def at_least_one_change(self) -> "AlertUpdate":
        if self.status is None and self.assignee is None and self.note is None:
            raise ValueError("provide at least one of status, assignee or note")
        return self


class IngestResult(BaseModel):
    parsed: int
    inserted: int
    skipped_lines: int
    duplicates: int
    alerts_upserted: int | None = None


class TopEntity(BaseModel):
    entity: str
    alerts: int
    events: int
    country: str | None
    abuse_score: int | None


class Stats(BaseModel):
    open_by_severity: dict[str, int]
    by_status: dict[str, int]
    failed_logins_24h: int
    top_attackers: list[TopEntity]
