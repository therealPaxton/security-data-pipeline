import json
from datetime import datetime, timezone

from secpipe.parsers import parse_auth_log, parse_falco_jsonl

REF = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)


def test_failed_password_invalid_user():
    line = "Dec  3 07:15:02 web-01 sshd[1234]: Failed password for invalid user admin from 185.220.101.42 port 51234 ssh2"
    [event] = parse_auth_log([line], REF).events
    assert event.status == "FAILED"
    assert event.username == "admin"
    assert event.invalid_user is True
    assert event.source_ip == "185.220.101.42"
    assert event.event_time == datetime(2026, 12, 3, 7, 15, 2, tzinfo=timezone.utc)


def test_accepted_publickey_with_key_suffix():
    line = ("Dec 13 07:15:09 web-01 sshd[1240]: Accepted publickey for alice from 10.0.1.15 "
            "port 52222 ssh2: ED25519 SHA256:abc")
    [event] = parse_auth_log([line], REF).events
    assert (event.status, event.auth_method, event.invalid_user) == ("SUCCESS", "publickey", False)


def test_ipv6_source():
    line = "Dec  3 07:15:02 web-01 sshd[1]: Failed password for root from 2001:db8::1 port 22 ssh2"
    [event] = parse_auth_log([line], REF).events
    assert event.source_ip == "2001:db8::1"


def test_unrelated_lines_are_skipped_not_fatal():
    lines = [
        "Dec  3 07:15:02 web-01 sshd[1]: Connection closed by 10.0.1.15 port 52000 [preauth]",
        "Dec  3 07:15:02 web-01 CRON[99]: pam_unix(cron:session): session opened",
        "garbage",
    ]
    result = parse_auth_log(lines, REF)
    assert result.events == []
    assert result.skipped == 3


def test_year_rollover():
    line = "Dec 31 23:59:59 web-01 sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2"
    [event] = parse_auth_log([line], datetime(2027, 1, 1, 0, 5, tzinfo=timezone.utc)).events
    assert event.event_time.year == 2026


def test_same_line_gets_same_hash():
    line = "Dec  3 07:15:02 web-01 sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2"
    a = parse_auth_log([line], REF).events[0]
    b = parse_auth_log([line + "\n"], REF).events[0]
    assert a.event_hash == b.event_hash


def falco(**overrides):
    doc = {
        "time": "2026-12-03T07:01:02.123456789Z",
        "rule": "Clear Log Activities",
        "priority": "Error",
        "output_fields": {"container.name": "prod-web", "proc.cmdline": "rm -rf /var/log/auth.log"},
        "tags": ["container", "mitre_defense_evasion", "T1070"],
    }
    doc.update(overrides)
    return json.dumps(doc)


def test_falco_event_with_nanoseconds_and_mitre_tag():
    [event] = parse_falco_jsonl([falco()]).events
    assert event.event_time == datetime(2026, 12, 3, 7, 1, 2, 123456, tzinfo=timezone.utc)
    assert event.mitre_tactic == "Defense Evasion"
    assert event.container_name == "prod-web"
    assert event.priority == "Error"


def test_falco_host_event_without_container():
    [event] = parse_falco_jsonl([falco(output_fields={}, tags=[])]).events
    assert event.container_name == "host"
    assert event.mitre_tactic is None


def test_falco_bad_lines_are_skipped():
    result = parse_falco_jsonl(["{not json", json.dumps({"rule": "x"}), "", falco()])
    assert len(result.events) == 1
    assert result.skipped == 2
