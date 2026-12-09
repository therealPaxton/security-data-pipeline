"""SQL for the API. Every function takes an open connection; the caller owns the transaction."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from psycopg2.extensions import connection as PgConnection
from psycopg2.extras import RealDictCursor

from .workflow import CLOSED, check_transition

ALERT_COLUMNS = """
    a.alert_id, a.alert_type, a.entity, a.severity, a.status, a.assignee,
    a.window_start, a.window_end, a.event_count, a.details,
    a.created_at, a.updated_at, a.resolved_at,
    r.source AS intel_source, r.abuse_score, r.country, r.isp, r.is_tor, r.is_proxy, r.is_hosting
"""
ALERT_FROM = """
    FROM alerts a
    LEFT JOIN ip_reputation r ON a.alert_type = 'ssh_brute_force' AND host(r.ip) = a.entity
"""
INTEL_KEYS = ("abuse_score", "country", "isp", "is_tor", "is_proxy", "is_hosting")


class NotFound(LookupError):
    pass


def encode_cursor(window_start: datetime, alert_id: int) -> str:
    raw = f"{window_start.isoformat()}|{alert_id}".encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_cursor(cursor: str) -> tuple[datetime, int]:
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)).decode()
        ts, alert_id = raw.split("|")
        return datetime.fromisoformat(ts), int(alert_id)
    except (binascii.Error, UnicodeDecodeError, ValueError) as exc:
        raise ValueError("invalid cursor") from exc


def shape_alert(row: dict[str, Any]) -> dict[str, Any]:
    """Fold the joined threat-intel columns into a nested `intel` object."""
    row = dict(row)
    source = row.pop("intel_source")
    intel = {k: row.pop(k) for k in INTEL_KEYS}
    row["intel"] = {"source": source, **intel} if source else None
    return row


@dataclass
class AlertFilters:
    severity: list[str] | None = None
    status: list[str] | None = None
    alert_type: str | None = None
    entity: str | None = None
    since: datetime | None = None
    until: datetime | None = None


def dict_rows(cur) -> list[dict]:
    """Rows as dicts, built with one zip per row.

    RealDictCursor sets each column with a Python-level __setitem__; on a 50-row page of
    21 columns that was the largest CPU cost of GET /v1/alerts (see docs/slo.md).
    """
    columns = [d.name for d in cur.description]
    return [dict(zip(columns, row)) for row in cur.fetchall()]


def list_alerts(conn: PgConnection, filters: AlertFilters, limit: int, cursor: str | None):
    """Newest first, keyset pagination on (window_start, alert_id).

    Unlike OFFSET, a keyset cursor stays correct while new alerts arrive and
    costs the same on page 1 and page 1,000 (it uses idx_alerts_page).
    """
    where, params = ["TRUE"], {}
    if filters.severity:
        where.append("a.severity = ANY(%(severity)s)")
        params["severity"] = filters.severity
    if filters.status:
        where.append("a.status = ANY(%(status)s)")
        params["status"] = filters.status
    if filters.alert_type:
        where.append("a.alert_type = %(alert_type)s")
        params["alert_type"] = filters.alert_type
    if filters.entity:
        where.append("a.entity = %(entity)s")
        params["entity"] = filters.entity
    if filters.since:
        where.append("a.window_start >= %(since)s")
        params["since"] = filters.since
    if filters.until:
        where.append("a.window_start < %(until)s")
        params["until"] = filters.until
    if cursor:
        params["c_ts"], params["c_id"] = decode_cursor(cursor)
        where.append("(a.window_start, a.alert_id) < (%(c_ts)s, %(c_id)s)")
    params["limit"] = limit + 1  # one extra row tells us whether another page exists

    sql = f"""
        SELECT {ALERT_COLUMNS} {ALERT_FROM}
        WHERE {" AND ".join(where)}
        ORDER BY a.window_start DESC, a.alert_id DESC
        LIMIT %(limit)s
    """
    with conn.cursor() as cur:
        cur.execute(sql, params)
        rows = dict_rows(cur)
    next_cursor = None
    if len(rows) > limit:
        rows = rows[:limit]
        last = rows[-1]
        next_cursor = encode_cursor(last["window_start"], last["alert_id"])
    return [shape_alert(r) for r in rows], next_cursor


def get_alert(conn: PgConnection, alert_id: int) -> dict[str, Any]:
    with conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute(f"SELECT {ALERT_COLUMNS} {ALERT_FROM} WHERE a.alert_id = %s", (alert_id,))
        row = cur.fetchone()
        if row is None:
            raise NotFound(alert_id)
        alert = shape_alert(row)

        cur.execute(
            """SELECT changed_at, actor, from_status, to_status, assignee, note
               FROM alert_history WHERE alert_id = %s ORDER BY changed_at, history_id""",
            (alert_id,),
        )
        alert["history"] = cur.fetchall()

        if alert["alert_type"] == "ssh_brute_force":
            cur.execute(
                """SELECT event_time, host, host(source_ip) AS source_ip, username, auth_method, status, invalid_user
                   FROM auth_events
                   WHERE source_ip = %(ip)s::inet
                     AND event_time BETWEEN %(start)s AND %(end)s + interval '10 minutes'
                   ORDER BY event_time DESC LIMIT 50""",
                {"ip": alert["entity"], "start": alert["window_start"], "end": alert["window_end"]},
            )
        elif alert["alert_type"] == "equipment_alarm":
            cur.execute(
                """SELECT event_time, equipment_id, event_type, code, name, category, data
                   FROM equipment_events
                   WHERE equipment_id = %(equipment)s AND code = %(alid)s
                     AND event_type IN ('alarm_set', 'alarm_cleared')
                     AND event_time BETWEEN %(start)s AND %(end)s + interval '10 minutes'
                   ORDER BY event_time DESC LIMIT 50""",
                {"equipment": alert["details"].get("equipment"), "alid": alert["details"].get("alid"),
                 "start": alert["window_start"], "end": alert["window_end"]},
            )
        else:
            cur.execute(
                """SELECT event_time, rule_name, priority, container_name, process_cmdline, mitre_tactic
                   FROM runtime_events
                   WHERE container_name = %(container)s AND rule_name = %(rule)s
                     AND event_time BETWEEN %(start)s AND %(end)s
                   ORDER BY event_time DESC LIMIT 50""",
                {"container": alert["details"].get("container"), "rule": alert["details"].get("rule"),
                 "start": alert["window_start"], "end": alert["window_end"]},
            )
        alert["related_events"] = cur.fetchall()
    return alert


def update_alert(conn: PgConnection, alert_id: int, actor: str, status: str | None,
                 assignee: str | None, note: str | None) -> None:
    """Apply a triage change and record it in alert_history.

    SELECT ... FOR UPDATE locks the row, so two analysts acting at once are
    serialised and the transition check always sees the latest status.
    Raises NotFound or workflow.InvalidTransition.
    """
    with conn.cursor() as cur:
        cur.execute("SELECT status FROM alerts WHERE alert_id = %s FOR UPDATE", (alert_id,))
        row = cur.fetchone()
        if row is None:
            raise NotFound(alert_id)
        current = row[0]
        if status is not None:
            check_transition(current, status)
        new_status = status or current
        cur.execute(
            """UPDATE alerts
               SET status = %(status)s,
                   assignee = COALESCE(%(assignee)s, assignee),
                   resolved_at = CASE WHEN %(closed)s THEN COALESCE(resolved_at, now()) ELSE NULL END,
                   updated_at = now()
               WHERE alert_id = %(id)s""",
            {"status": new_status, "assignee": assignee, "closed": new_status in CLOSED, "id": alert_id},
        )
        cur.execute(
            """INSERT INTO alert_history (alert_id, actor, from_status, to_status, assignee, note)
               VALUES (%s, %s, %s, %s, %s, %s)""",
            (alert_id, actor, current if status else None, status, assignee, note),
        )


def stats(conn: PgConnection) -> dict[str, Any]:
    with conn.cursor() as cur:
        cur.execute("""SELECT severity, count(*) FROM alerts
                       WHERE status IN ('open', 'acknowledged') GROUP BY severity""")
        open_by_severity = dict(cur.fetchall())
        cur.execute("SELECT status, count(*) FROM alerts GROUP BY status")
        by_status = dict(cur.fetchall())
        cur.execute("""SELECT count(*) FROM auth_events
                       WHERE status = 'FAILED' AND event_time >= now() - interval '24 hours'""")
        failed = cur.fetchone()[0]
    with conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute(f"""
            SELECT a.entity, count(*) AS alerts, sum(a.event_count)::int AS events,
                   max(r.country) AS country, max(r.abuse_score) AS abuse_score
            {ALERT_FROM}
            WHERE a.alert_type = 'ssh_brute_force'
            GROUP BY a.entity
            ORDER BY events DESC, a.entity
            LIMIT 5""")
        top = cur.fetchall()
    return {"open_by_severity": open_by_severity, "by_status": by_status,
            "failed_logins_24h": failed, "top_attackers": top}
