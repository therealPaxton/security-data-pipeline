# Security Alert Platform: Detection Pipeline, Equipment Integration + Triage API

![CI](https://github.com/therealPaxton/security-data-pipeline/actions/workflows/ci.yml/badge.svg)
[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/therealPaxton/security-data-pipeline)

A backend system that turns raw security logs into alerts that analysts can work on.

- **REST API (FastAPI):** push logs over HTTP, list and filter alerts with keyset pagination, and move them
  through a triage workflow (open → acknowledged → resolved / false positive). Every change is written to
  an audit trail. Calls are authenticated with API keys.
- **Detection pipeline (Airflow):** hourly ingestion of **OpenSSH auth logs** and **Falco runtime events**
  into PostgreSQL. SSH brute-force attacks are detected with SQL window functions, and an attack that ends in
  a successful login is escalated to critical. Attacker IPs are enriched with **AbuseIPDB** threat intel.
- **Dashboard (Grafana):** provisioned automatically, reading through a read-only database role.

> **About the data.** The repo ships a generator that writes *simulated* logs in the real `auth.log` and
> Falco JSON formats, so the whole stack runs on a laptop. The parsers do not depend on it: real `auth.log`
> and Falco `json_output` files are processed the same way, through the API or a file drop.

## Architecture

```mermaid
flowchart LR
    subgraph Sources
        A[auth.log<br/>sshd]
        F[Falco JSON]
    end
    A -- file drop --> I
    F -- file drop --> I
    A -- POST /v1/ingest --> API
    F -- POST /v1/ingest --> API
    subgraph AF["Airflow DAG, hourly"]
        I[ingest<br/>parse + dedupe] --> D[detect<br/>SQL rules] --> E[enrich<br/>AbuseIPDB / ip-api]
    end
    API[FastAPI service<br/>API-key auth] <--> P[(PostgreSQL)]
    I --> P
    D --> P
    E --> P
    P --> G[Grafana<br/>read-only role]
    U[Analyst / SOAR tool] -- GET / PATCH /v1/alerts --> API
```

## REST API

Interactive OpenAPI docs: http://localhost:8000/docs. All `/v1` routes need an `X-API-Key` header.

| Method | Path | What it does |
|---|---|---|
| `GET` | `/health` | Liveness and database check (no key needed) |
| `POST` | `/v1/ingest/{auth-log\|falco}` | Push raw log lines (text/plain, max 5 MB). `?detect=true` runs detection right away. Re-sending lines is a no-op |
| `GET` | `/v1/alerts` | Filter by `severity`, `status`, `alert_type`, `entity`, `since`, `until`. Newest first, keyset pagination via `cursor` |
| `GET` | `/v1/alerts/{id}` | Alert plus threat intel, audit history, and the raw events behind it |
| `PATCH` | `/v1/alerts/{id}` | Change `status`, `assignee` and/or add a `note`. Invalid transitions return `409` |
| `GET` | `/v1/stats` | Open alerts by severity, status counts, failed logins (24 h), top attacking IPs |

```bash
KEY=replace-with-your-key
curl -s -X POST "localhost:8000/v1/ingest/auth-log?detect=true" \
     -H "X-API-Key: $KEY" -H "Content-Type: text/plain" --data-binary @/var/log/auth.log
# {"parsed": 181, "inserted": 181, "skipped_lines": 5, "duplicates": 0, "alerts_upserted": 2}

curl -s "localhost:8000/v1/alerts?severity=critical&status=open&limit=20" -H "X-API-Key: $KEY"

curl -s -X PATCH localhost:8000/v1/alerts/42 -H "X-API-Key: $KEY" -H "Content-Type: application/json" \
     -d '{"status": "acknowledged", "assignee": "bo-yan", "note": "blocking at the firewall"}'
```

### Design decisions

- **Keyset pagination, not OFFSET.** The cursor encodes `(window_start, alert_id)` and the query uses
  `WHERE (window_start, alert_id) < cursor` on a matching index. Pages stay correct while new alerts
  arrive, and page 1,000 costs the same as page 1.
- **Triage as a state machine.** Allowed transitions live in one pure module (`api/workflow.py`) with its
  own tests. `SELECT ... FOR UPDATE` locks the alert during a change, so two analysts acting at once are
  serialised and the check always sees the latest status.
- **Audit trail.** `alert_history` records the actor (the API key's name), the old and new status, the
  assignee and the note for every change.
- **Detection never overwrites triage.** Re-running detection updates counts and severity but leaves
  `status` and `assignee` alone (covered by a test).
- **API keys are stored only as SHA-256 digests** and compared in constant time. The service refuses to
  start with no keys configured, and rejects keys shorter than 16 characters.
- **Blocking DB work stays off the event loop.** psycopg2 calls run in FastAPI's thread pool, on a
  connection pool with one transaction per request (commit on success, rollback on error).
- **Bursts wait for a connection instead of failing.** Load testing showed that psycopg2's pool raises
  at once when more requests than connections arrive: with 40 concurrent requests and 10 connections,
  30 returned `500`. `api/pool.py` puts a semaphore in front of the pool, so a request waits up to
  `API_DB_POOL_TIMEOUT_SECONDS` for a connection and only then gets `503` with `Retry-After`.
- **Safe concurrent startup.** API workers and Airflow apply the schema under a Postgres advisory lock.
  Upgrades from older schema versions use `ADD COLUMN IF NOT EXISTS`.
- **Upload limits.** Bodies over 5 MB are rejected with `413`, using `Content-Length` before the body is read.

## Equipment integration (SECS/GEM)

`src/secpipe/equipment/` connects the platform to factory tools over **SECS/GEM**, the SEMI standard
that semiconductor equipment uses to talk to factory systems (HSMS = SECS messages over TCP).

```mermaid
sequenceDiagram
    participant T as Simulated tool (equipment, HSMS passive)
    participant H as Host (secpipe.equipment.host)
    participant P as PostgreSQL
    H->>T: connect, S1F13 establish communication
    H->>T: S5F3 enable alarms, S2F33/35/37 subscribe events
    T->>H: S6F11 event report (ProcessCompleted: wafer, recipe, temp)
    H->>P: equipment_events
    T->>H: S5F1 alarm report (VacuumFault, set)
    H->>P: equipment_events + alarm detection runs immediately
```

| Piece | What it does |
|---|---|
| `catalog.py` | The demo tool's "GEM manual": 4 alarms, 4 collection events, 3 data values |
| `simulator.py` | A simulated etch tool built on `secsgem` that plays a scenario: 2 wafers, a flapping particle alarm, a door alarm, a vacuum fault |
| `host.py` | Connects to a tool, enables alarms, subscribes to events, and turns every S5F1 / S6F11 into a row in `equipment_events` |
| `model.py` | Pure conversions, e.g. decoding the ALCD byte (top bit = set, low bits = SEMI E5 category) |

**Detection rule:** an alarm in a safety or irrecoverable category is **critical** the first time it is
set; any other alarm becomes a **high "alarm storm"** once it is set `EQUIPMENT_ALARM_STORM_THRESHOLD`
times (default 3) within an hour. The host runs the rule as soon as an alarm arrives (event-driven), and
the hourly pipeline runs it again; both upsert, so they never duplicate an alert.

**Simulation tests** (`tests/test_equipment_simulation.py`) start the simulated tool and the host on a
free localhost port and exchange real HSMS messages. One test checks the protocol layer alone (no
database), one runs the whole chain into PostgreSQL and checks the alerts, and one kills the tool
process and checks that the host process exits so it can be restarted (see below).

Run it locally:

```bash
pip install -r requirements-api.txt
PYTHONPATH=src python -m secpipe.equipment sim --port 5000 --repeat-every 0      # terminal 1
PYTHONPATH=src SECURITY_DATABASE_URL=postgresql://... \
  python -m secpipe.equipment host --port 5000 --equipment-id ETCH-01            # terminal 2
```

With Docker, `make up` starts `equipment-sim` and `equipment-host` too; alerts appear in the API and
the Grafana panel **Equipment alarms (SECS/GEM)**.

**When the tool restarts, the host restarts too.** Testing in Docker showed that after a tool restart
secsgem 0.3 keeps the host's GEM state at COMMUNICATING, so the next handshake raises
`WrongSourceStateError`, and the restarted tool never gets its alarms re-enabled: alarms were silently
lost. Rebuilding the handler in-process was not reliable either (the old one's `disable()` can hang and
its thread can reconnect and take the tool's only HSMS session). So the host watches the HSMS link and,
when it drops, exits with code 1; Docker (`restart: unless-stopped`) starts a clean host that enables
the alarms and subscribes to the events again.

Known issue: secsgem 0.3 can hang in `disable()` if the peer disconnects while it restarts its listener.
`safe_disable()` runs shutdown on a daemon thread with a timeout so the process still exits.

## Detection logic

**SSH brute force** (`src/secpipe/detection.py`)

1. Failed logins per source IP are split into *bursts*: a gap longer than the window starts a new burst
   (gaps-and-islands with `LAG` and a running `SUM`).
2. Inside each burst, a `RANGE BETWEEN '5 minutes' PRECEDING AND CURRENT ROW` frame counts failures in a sliding window.
3. A burst whose busiest window reaches `BRUTE_FORCE_THRESHOLD` (default 5) becomes a **high** alert.
4. If the same IP logs in successfully during the burst or within one window after it, the alert is
   escalated to **critical** and records which account was compromised.

**Falco runtime:** events of priority Error and above are grouped per container, rule and hour. Critical
and above become critical alerts.

All rules use `INSERT ... ON CONFLICT DO UPDATE`, so running detection twice never duplicates an incident.

## Data model

| Table / view | Contents |
|---|---|
| `auth_events` | One row per sshd `Accepted` / `Failed` line, keyed by a SHA-256 of the raw line |
| `runtime_events` | One row per Falco event, with the MITRE ATT&CK tactic taken from Falco's tags |
| `alerts` | Detected incidents with triage status and assignee; `UNIQUE (alert_type, entity, window_start)` |
| `alert_history` | Audit trail of every triage change |
| `ip_reputation` | Cached threat intel per IP (TTL, default 24 h) |
| `alert_overview` | Alerts joined with threat intel, used by Grafana |

## Pipeline engineering

- **Idempotent loads.** Each event has a content hash with a `UNIQUE` constraint and `ON CONFLICT DO NOTHING`,
  so Airflow retries and re-sent files insert nothing new. Processed files move to `data/archive/`.
- **Parsers are pure functions.** Unmatched lines are counted and skipped, never fatal. They handle invalid
  users, public-key logins, IPv6, Falco's nanosecond timestamps, and the missing year in syslog timestamps.
- **Enrichment cannot break the pipeline.** AbuseIPDB `v2/check` first, ip-api.com as fallback, retries with
  backoff, results cached. Private and reserved IPs are never sent to third parties.
- **No secrets in code.** Every credential comes from `.env` (git-ignored). Services bind to `127.0.0.1`.

## Performance

Measured with `scripts/benchmark.py` on **simulated data** on one 2-vCPU machine, with PostgreSQL, the
API and the load generator all on localhost. Full results and method: [docs/benchmark.md](docs/benchmark.md).

| What | Result |
|---|---|
| ETL: parse + load 1,000,000 OpenSSH events | 48 s, about **20,800 events/s** |
| Same files re-ingested 3 times | **0 new rows** each time (idempotent loads) |
| Brute-force detection over 1M events | **2.1 s** with the composite index; still running after 300 s without it (over 140x) |
| Page of 50 at row 250,000 of 500,000 alerts | keyset **1.3 ms** vs OFFSET 278 ms (**210x faster**) |
| `GET /v1/alerts`, one client | p95 **10 ms** |
| `GET /v1/alerts`, 20 concurrent clients | p95 196 ms, 166 req/s, **0 errors** (30 of 40 failed before the pool fix) |

```bash
BENCH_DATABASE_URL=postgresql://postgres@localhost/secpipe_bench \
PYTHONPATH=src python scripts/benchmark.py --out docs/benchmark.md   # drops and recreates the tables
```

## Quick start

**In the browser (no install):** click *Open in GitHub Codespaces* above. The codespace creates `.env`
with random passwords (`cat .env` shows them) and starts the stack; open the forwarded ports from the
**Ports** tab. A 4-core codespace uses the free monthly quota at 4 core-hours per hour, so stop it when done.

**On your machine:** requirements: Docker with Compose v2.

```bash
make setup     # creates .env from .env.example: set the passwords and API_KEYS
make up
```

| Service | URL |
|---|---|
| API docs | http://localhost:8000/docs |
| Airflow | http://localhost:8080 (turn on `security_threat_detection_pipeline`) |
| Grafana | http://localhost:3000 (dashboard **Security > Security Pipeline Overview**) |

With `GENERATE_SAMPLE_DATA=true`, each DAG run first writes a fresh batch of simulated logs.

API only, without Docker:

```bash
pip install -r requirements-api.txt
export SECURITY_DATABASE_URL=postgresql://user:pass@localhost:5432/security_logs
export API_KEYS="me:$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
PYTHONPATH=src uvicorn --factory secpipe.api.app:create_app --reload
```

## Tests

```bash
pip install -r requirements-dev.txt
pytest                                    # unit tests only
TEST_DATABASE_URL=postgresql://... pytest # + integration tests on a real Postgres
```

65 tests, 82% line coverage (`pytest --cov=secpipe`, also reported in CI). Unit tests cover the parsers, the connection pool under bursts, the triage state machine, cursors, API-key handling, ALCD decoding, and the
threat-intel fallbacks (HTTP is faked). Integration tests run on a real Postgres. They cover the SQL
detection rules, idempotent ingestion, and the HTTP API end to end through FastAPI's TestClient: auth,
filters, pagination over every page, triage transitions with the audit trail, the upload limit, and
detection leaving triage untouched. GitHub Actions runs lint and both suites against a Postgres 16 service.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SECURITY_DATABASE_URL` | - | Postgres URL for the security data |
| `API_KEYS` | - | `name:key` pairs for the REST API (required to start it) |
| `ABUSEIPDB_API_KEY` | empty | Enables AbuseIPDB lookups |
| `ENABLE_IP_API_FALLBACK` | `true` | Use ip-api.com when AbuseIPDB is unavailable |
| `BRUTE_FORCE_THRESHOLD` | `5` | Failures in one window that raise an alert |
| `BRUTE_FORCE_WINDOW_MINUTES` | `5` | Sliding window size |
| `DETECTION_LOOKBACK_HOURS` | `24` | How far back each detection run looks |
| `REPUTATION_TTL_HOURS` | `24` | How long threat intel is cached |
| `GENERATE_SAMPLE_DATA` | `false` | DAG writes simulated logs each run (demo) |
| `API_DB_POOL_SIZE` | `10` | Database connections per API process |
| `API_DB_POOL_TIMEOUT_SECONDS` | `5` | How long a request waits for a connection before `503` |

## Known limitations

- Syslog timestamps carry no time zone; they are treated as UTC.
- A burst that started before the lookback window gets a new `window_start` once its first events age out.
- API keys have no scopes or expiry yet; every key can read and triage.
- Performance numbers come from one 2-vCPU machine and simulated data; production hardware and real
  traffic patterns will give different absolute numbers.

## Possible next steps

- Kubernetes manifests (Deployment, Service, readiness and liveness probes) and a Prometheus `/metrics`
  endpoint with latency SLOs
- Per-key scopes (read-only vs. triage) and key rotation
- Rate limiting on `/v1/ingest`
- Webhook or Slack notification when a critical alert is created
- Rules for password spraying (one IP, many users)

---
Author: Bo-Yan Chen
