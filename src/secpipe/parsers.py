"""Parsers for OpenSSH auth.log lines and Falco JSON events.

Both parsers are pure functions (no I/O besides reading the given lines) so they
are easy to unit-test. Lines that do not match are skipped and counted, never
fatal: real log files contain plenty of unrelated lines.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable

log = logging.getLogger(__name__)

# Example lines:
#   Dec  3 07:15:02 web-01 sshd[1234]: Failed password for invalid user admin from 185.220.101.42 port 51234 ssh2
#   Dec  3 07:15:09 web-01 sshd[1240]: Accepted publickey for alice from 10.0.1.15 port 52222 ssh2: ED25519 SHA256:...
SSHD_PATTERN = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) sshd\[\d+\]: "
    r"(?P<result>Failed|Accepted) (?P<method>password|publickey|keyboard-interactive/pam) "
    r"for (?P<invalid>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[0-9A-Fa-f:.]+) port (?P<port>\d+)"
)

# Falco tags MITRE tactics as e.g. "mitre_credential_access".
MITRE_TACTICS = {
    "mitre_reconnaissance": "Reconnaissance",
    "mitre_initial_access": "Initial Access",
    "mitre_execution": "Execution",
    "mitre_persistence": "Persistence",
    "mitre_privilege_escalation": "Privilege Escalation",
    "mitre_defense_evasion": "Defense Evasion",
    "mitre_credential_access": "Credential Access",
    "mitre_discovery": "Discovery",
    "mitre_lateral_movement": "Lateral Movement",
    "mitre_collection": "Collection",
    "mitre_command_and_control": "Command and Control",
    "mitre_exfiltration": "Exfiltration",
    "mitre_impact": "Impact",
}


def _hash(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AuthEvent:
    event_time: datetime
    host: str
    source_ip: str
    username: str
    auth_method: str
    status: str  # SUCCESS | FAILED
    invalid_user: bool
    event_hash: str


@dataclass(frozen=True)
class RuntimeEvent:
    event_time: datetime
    rule_name: str
    priority: str
    container_name: str
    process_cmdline: str | None
    mitre_tactic: str | None
    event_hash: str


@dataclass
class ParseResult:
    events: list
    skipped: int = 0


def _syslog_time(ts: str, reference: datetime) -> datetime:
    """Syslog timestamps have no year or zone; assume UTC and infer the year.

    A timestamp more than a day ahead of the reference must be from last year
    (e.g. a Dec 31 line read on Jan 1).
    """
    parsed = datetime.strptime(f"{reference.year} {' '.join(ts.split())}", "%Y %b %d %H:%M:%S")
    parsed = parsed.replace(tzinfo=timezone.utc)
    if parsed > reference + timedelta(days=1):
        parsed = parsed.replace(year=reference.year - 1)
    return parsed


def parse_auth_log(lines: Iterable[str], reference: datetime | None = None) -> ParseResult:
    reference = reference or datetime.now(timezone.utc)
    result = ParseResult(events=[])
    for raw in lines:
        line = raw.rstrip("\n")
        match = SSHD_PATTERN.match(line)
        if not match:
            result.skipped += 1
            continue
        result.events.append(
            AuthEvent(
                event_time=_syslog_time(match["ts"], reference),
                host=match["host"],
                source_ip=match["ip"],
                username=match["user"],
                auth_method=match["method"],
                status="SUCCESS" if match["result"] == "Accepted" else "FAILED",
                invalid_user=bool(match["invalid"]),
                event_hash=_hash("auth", line),
            )
        )
    return result


def _falco_time(value: str) -> datetime:
    """Falco emits RFC 3339 with nanoseconds, e.g. 2026-12-03T07:01:02.123456789Z."""
    value = value.strip().replace("Z", "+00:00")
    match = re.match(r"^(.*T\d{2}:\d{2}:\d{2})(\.\d+)?(.*)$", value)
    if not match:
        raise ValueError(f"unrecognised time: {value!r}")
    base, frac, tz = match.groups()
    frac = (frac or ".0")[:7]  # keep microseconds only
    return datetime.fromisoformat(f"{base}{frac}{tz or '+00:00'}")


def parse_falco_jsonl(lines: Iterable[str]) -> ParseResult:
    result = ParseResult(events=[])
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        try:
            doc = json.loads(line)
            fields = doc.get("output_fields") or {}
            tactic = next(
                (MITRE_TACTICS[t] for t in doc.get("tags", []) if t in MITRE_TACTICS), None
            )
            result.events.append(
                RuntimeEvent(
                    event_time=_falco_time(doc["time"]),
                    rule_name=doc["rule"],
                    priority=doc["priority"].capitalize(),
                    container_name=fields.get("container.name") or "host",
                    process_cmdline=fields.get("proc.cmdline"),
                    mitre_tactic=tactic,
                    event_hash=_hash("falco", line),
                )
            )
        except (ValueError, KeyError, AttributeError, TypeError) as exc:
            log.debug("skipping falco line: %s", exc)
            result.skipped += 1
    return result
