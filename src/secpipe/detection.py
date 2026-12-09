"""Detection rules. Each rule upserts into `alerts`, so re-running is safe."""

from __future__ import annotations

from datetime import datetime

from psycopg2.extensions import connection as PgConnection

# SSH brute force.
#  1. Split each IP's failed logins into bursts: a gap longer than the window
#     starts a new burst (gaps-and-islands with LAG + running SUM).
#  2. Within a burst, count failures in a sliding window (RANGE frame).
#  3. A burst whose busiest window reaches the threshold becomes an alert.
#     If the same IP then logs in successfully, it is escalated to critical.
BRUTE_FORCE_SQL = """
WITH failures AS (
    SELECT source_ip, event_time, username, invalid_user,
           CASE WHEN LAG(event_time) OVER w IS NULL
                  OR event_time - LAG(event_time) OVER w > make_interval(mins => %(window)s)
                THEN 1 ELSE 0 END AS starts_burst
    FROM auth_events
    WHERE status = 'FAILED' AND event_time >= %(since)s
    WINDOW w AS (PARTITION BY source_ip ORDER BY event_time)
),
bursts AS (
    SELECT *,
           SUM(starts_burst) OVER (PARTITION BY source_ip ORDER BY event_time
                                   ROWS UNBOUNDED PRECEDING) AS burst_id,
           COUNT(*) OVER (PARTITION BY source_ip ORDER BY event_time
                          RANGE BETWEEN make_interval(mins => %(window)s) PRECEDING
                                    AND CURRENT ROW) AS failures_in_window
    FROM failures
),
candidates AS (
    SELECT source_ip,
           MIN(event_time)             AS window_start,
           MAX(event_time)             AS window_end,
           COUNT(*)                    AS event_count,
           MAX(failures_in_window)     AS peak_failures,
           ARRAY_AGG(DISTINCT username ORDER BY username) AS usernames,
           BOOL_OR(invalid_user)       AS tried_invalid_users
    FROM bursts
    GROUP BY source_ip, burst_id
    HAVING MAX(failures_in_window) >= %(threshold)s
),
scored AS (
    SELECT c.*,
           s.first_success,
           s.success_user
    FROM candidates c
    LEFT JOIN LATERAL (
        SELECT a.event_time AS first_success, a.username AS success_user
        FROM auth_events a
        WHERE a.source_ip = c.source_ip
          AND a.status = 'SUCCESS'
          AND a.event_time BETWEEN c.window_start
                               AND c.window_end + make_interval(mins => %(window)s)
        ORDER BY a.event_time
        LIMIT 1
    ) s ON TRUE
)
INSERT INTO alerts (alert_type, entity, severity, window_start, window_end, event_count, details)
SELECT 'ssh_brute_force',
       host(source_ip),
       CASE WHEN first_success IS NOT NULL THEN 'critical' ELSE 'high' END,
       window_start,
       window_end,
       event_count,
       jsonb_build_object(
           'peak_failures_in_window', peak_failures,
           'window_minutes', %(window)s,
           'usernames', to_jsonb(usernames),
           'tried_invalid_users', tried_invalid_users,
           'success_after_burst', first_success IS NOT NULL,
           'success_user', success_user,
           'success_time', first_success
       )
FROM scored
ON CONFLICT (alert_type, entity, window_start) DO UPDATE
   SET window_end  = EXCLUDED.window_end,
       event_count = EXCLUDED.event_count,
       severity    = EXCLUDED.severity,
       details     = EXCLUDED.details,
       updated_at  = now()
RETURNING alert_id
"""

# Falco: group high-priority runtime events per container, rule and hour.
RUNTIME_SQL = """
INSERT INTO alerts (alert_type, entity, severity, window_start, window_end, event_count, details)
SELECT 'falco_runtime',
       container_name || ' / ' || rule_name,
       CASE WHEN BOOL_OR(priority IN ('Critical', 'Alert', 'Emergency')) THEN 'critical' ELSE 'high' END,
       date_trunc('hour', MIN(event_time)),
       MAX(event_time),
       COUNT(*),
       jsonb_build_object(
           'container', container_name,
           'rule', rule_name,
           'mitre_tactic', MAX(mitre_tactic),
           'sample_cmdline', MIN(process_cmdline)
       )
FROM runtime_events
WHERE event_time >= %(since)s
  AND priority IN ('Error', 'Critical', 'Alert', 'Emergency')
GROUP BY container_name, rule_name, date_trunc('hour', event_time)
ON CONFLICT (alert_type, entity, window_start) DO UPDATE
   SET window_end  = EXCLUDED.window_end,
       event_count = EXCLUDED.event_count,
       severity    = EXCLUDED.severity,
       details     = EXCLUDED.details,
       updated_at  = now()
RETURNING alert_id
"""


# Equipment alarms (SECS/GEM): group alarm_set events per tool, alarm and hour.
#  * a safety or irrecoverable alarm is critical the first time it is set;
#  * any other alarm becomes a high "alarm storm" once it is set storm_threshold times.
EQUIPMENT_SQL = """
INSERT INTO alerts (alert_type, entity, severity, window_start, window_end, event_count, details)
SELECT 'equipment_alarm',
       equipment_id || ' / ' || name,
       CASE WHEN BOOL_OR(category = ANY(%(critical)s)) THEN 'critical' ELSE 'high' END,
       date_trunc('hour', MIN(event_time)),
       MAX(event_time),
       COUNT(*),
       jsonb_build_object(
           'equipment', equipment_id,
           'alid', code,
           'alarm', name,
           'category', MAX(category),
           'text', MAX(data->>'text'),
           'reason', CASE WHEN BOOL_OR(category = ANY(%(critical)s)) THEN 'critical_category'
                          ELSE 'alarm_storm' END
       )
FROM equipment_events
WHERE event_type = 'alarm_set' AND event_time >= %(since)s
GROUP BY equipment_id, code, name, date_trunc('hour', event_time)
HAVING BOOL_OR(category = ANY(%(critical)s)) OR COUNT(*) >= %(threshold)s
ON CONFLICT (alert_type, entity, window_start) DO UPDATE
   SET window_end  = EXCLUDED.window_end,
       event_count = EXCLUDED.event_count,
       severity    = EXCLUDED.severity,
       details     = EXCLUDED.details,
       updated_at  = now()
RETURNING alert_id
"""


def detect_equipment_alarms(conn: PgConnection, since: datetime, storm_threshold: int = 3) -> int:
    from .equipment.model import CRITICAL_CATEGORIES  # pure module, no secsgem import

    with conn.cursor() as cur:
        cur.execute(EQUIPMENT_SQL, {"since": since, "threshold": storm_threshold,
                                    "critical": sorted(CRITICAL_CATEGORIES)})
        return cur.rowcount


def detect_brute_force(conn: PgConnection, since: datetime, threshold: int, window_minutes: int) -> int:
    with conn.cursor() as cur:
        cur.execute(BRUTE_FORCE_SQL, {"since": since, "threshold": threshold, "window": window_minutes})
        return cur.rowcount


def detect_runtime(conn: PgConnection, since: datetime) -> int:
    with conn.cursor() as cur:
        cur.execute(RUNTIME_SQL, {"since": since})
        return cur.rowcount
