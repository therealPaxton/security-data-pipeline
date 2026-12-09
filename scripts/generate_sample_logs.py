"""Generate SIMULATED sample logs for local demos and tests.

Writes files in the real formats the pipeline parses:
  * <prefix>_auth.log   - OpenSSH syslog lines (as in /var/log/auth.log)
  * <prefix>_falco.jsonl - Falco JSON output (json_output: true)

Scenario (all timestamps relative to now, UTC):
  * internal users logging in normally, with occasional typos
  * 185.220.101.42  - fast SSH brute force on root/admin (should alert: high)
  * 45.155.205.99   - brute force that ends in a successful login (should alert: critical)
  * 185.220.101.43  - slow scanner, one attempt every 7 minutes (should NOT alert)
  * a handful of Falco runtime detections mapped to MITRE ATT&CK tactics

The attacker addresses are public IPs that appear on threat-intel feeds; they
are used only so the enrichment step has something real to look up.
"""

from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path


def syslog_ts(dt: datetime) -> str:
    return f"{dt:%b} {dt.day:>2} {dt:%H:%M:%S}"


def sshd_line(dt: datetime, host: str, pid: int, ok: bool, user: str, ip: str,
              method: str = "password", invalid: bool = False) -> str:
    result = "Accepted" if ok else "Failed"
    who = f"invalid user {user}" if invalid else user
    return f"{syslog_ts(dt)} {host} sshd[{pid}]: {result} {method} for {who} from {ip} port {random.randint(30000, 65000)} ssh2"


def build_auth_lines(now: datetime, rng: random.Random) -> list[str]:
    lines: list[tuple[datetime, str]] = []
    start = now - timedelta(minutes=60)
    pid = 2000

    def add(dt, *args, **kwargs):
        nonlocal pid
        pid += 1
        lines.append((dt, sshd_line(dt, "web-01", pid, *args, **kwargs)))

    # Normal traffic: one login roughly every 30 s.
    internal = ["10.0.1.15", "10.0.1.22", "192.168.1.105", "172.16.0.8"]
    for i in range(120):
        dt = start + timedelta(seconds=i * 30 + rng.randint(0, 20))
        ok = rng.random() > 0.08
        add(dt, ok, rng.choice(["alice", "bob", "charlie"]), rng.choice(internal),
            method="publickey" if ok and rng.random() > 0.3 else "password")
        # Unrelated sshd noise that the parser must skip.
        if i % 25 == 0:
            lines.append((dt, f"{syslog_ts(dt)} web-01 sshd[{pid}]: Connection closed by 10.0.1.15 port 52000 [preauth]"))

    # Fast brute force.
    burst = now - timedelta(minutes=30)
    for j in range(30):
        user = rng.choice(["root", "admin", "oracle", "test"])
        add(burst + timedelta(seconds=j * 3), False, user, "185.220.101.42",
            invalid=user in {"oracle", "test"})

    # Brute force followed by a successful login.
    burst2 = now - timedelta(minutes=18)
    for j in range(12):
        add(burst2 + timedelta(seconds=j * 5), False, "deploy", "45.155.205.99")
    add(burst2 + timedelta(seconds=75), True, "deploy", "45.155.205.99")

    # Slow scanner below the threshold.
    for j in range(6):
        add(start + timedelta(minutes=j * 7), False, "root", "185.220.101.43")

    lines.sort(key=lambda item: item[0])
    return [text for _, text in lines]


FALCO_RULES = [
    ("Read sensitive file untrusted", "Warning", "cat /etc/shadow", "prod-web", ["mitre_credential_access", "T1555"]),
    ("Detect crypto miners using the Stratum protocol", "Critical",
     "xmrig --url stratum+tcp://pool.example.net:3333", "worker-02", ["mitre_impact", "T1496"]),
    ("Search Private Keys or Passwords", "Warning", "find / -name id_rsa", "api-gateway", ["mitre_credential_access", "T1552"]),
    ("Clear Log Activities", "Error", "rm -rf /var/log/auth.log", "prod-web", ["mitre_defense_evasion", "T1070"]),
    ("Terminal shell in container", "Notice", "/bin/sh -i", "httpd-frontend", ["mitre_execution", "T1059"]),
]


def build_falco_lines(now: datetime, rng: random.Random) -> list[str]:
    out = []
    start = now - timedelta(minutes=20)
    for idx in range(12):
        rule, priority, cmd, container, tags = rng.choice(FALCO_RULES)
        dt = start + timedelta(seconds=idx * 90)
        ts = dt.strftime("%Y-%m-%dT%H:%M:%S.%f") + f"{rng.randint(0, 999):03d}Z"  # nanoseconds, like Falco
        out.append(json.dumps({
            "time": ts,
            "rule": rule,
            "priority": priority,
            "output": f"{dt:%H:%M:%S} {priority}: {rule} (container={container} cmdline={cmd})",
            "output_fields": {"container.name": container, "proc.cmdline": cmd, "user.name": "root"},
            "tags": tags + ["container"],
            "source": "syscall",
            "hostname": "worker-node-01",
        }))
    return out


def generate(out_dir: Path, now: datetime | None = None, seed: int | None = None) -> list[Path]:
    now = now or datetime.now(timezone.utc)
    rng = random.Random(seed)
    random.seed(seed)
    out_dir.mkdir(parents=True, exist_ok=True)
    prefix = now.strftime("%Y%m%dT%H%M%S")
    auth = out_dir / f"{prefix}_auth.log"
    falco = out_dir / f"{prefix}_falco.jsonl"
    auth.write_text("\n".join(build_auth_lines(now, rng)) + "\n", encoding="utf-8")
    falco.write_text("\n".join(build_falco_lines(now, rng)) + "\n", encoding="utf-8")
    return [auth, falco]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, default=Path("data/incoming"))
    parser.add_argument("--seed", type=int, default=None)
    args = parser.parse_args()
    for path in generate(args.out, seed=args.seed):
        print(f"wrote {path}")
