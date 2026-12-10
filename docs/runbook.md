# Runbook

What to do when something breaks. Every Prometheus alert links to a section here. Each section is
**symptom → check → fix → verify**. Commands are for Docker Compose (run in the repo folder); the
Kubernetes equivalent follows where it differs (namespace `secpipe`).

Quick status of everything:

```bash
docker compose ps                                   # every service Up / healthy?
curl -s localhost:8000/livez; curl -s localhost:8000/health
curl -s localhost:9090/api/v1/alerts | python3 -m json.tool | grep -E '"alertname"|"state"'
```

```bash
kubectl -n secpipe get pods                          # Kubernetes: all Running and READY?
kubectl -n secpipe get events --sort-by=.lastTimestamp | tail -20
```

---

## API is down

Alert `ApiDown` (page): Prometheus cannot scrape any API instance for 2 minutes.

**Check**

```bash
docker compose ps api
docker compose logs --tail 50 api
```

* `Exited` with `API_KEYS is empty: refusing to start an unauthenticated API` → `API_KEYS` is missing
  from `.env`. This is deliberate: the API never starts without authentication.
* `Application startup failed` with a `psycopg2.OperationalError` → the database is not reachable;
  go to [Database is down](#database-is-down).
* Running but `/livez` does not answer → the process is stuck; capture `docker compose logs api`, then
  restart it.

**Fix**: `docker compose up -d api` (or `docker compose restart api`).
Kubernetes: `kubectl -n secpipe describe pod -l app=api` shows failing probes; `CrashLoopBackOff` with
the same messages as above has the same causes. `kubectl -n secpipe rollout restart deployment/api`
restarts pods one at a time without dropping requests.

**Verify**: `curl -s localhost:8000/health` returns `{"status":"ok"}`, and in Prometheus
`sum(up{job="api"})` equals the number of API instances.

## API returns 5xx

Alerts `ApiAvailabilityFastBurn` (page) / `ApiAvailabilitySlowBurn` (ticket): the 99.9% availability
SLO's error budget is burning fast. See docs/slo.md for the thresholds.

**Check** which route and status, in Prometheus (localhost:9090) or the Grafana **API SLOs** dashboard:

```promql
sum by (route, status) (rate(http_requests_total{status=~"5.."}[5m]))
```

* Mostly `503` → [the connection pool is exhausted](#api-returns-503-pool-exhausted).
* `500` on one route → a code or data error; the traceback is in `docker compose logs api`.
* `500` everywhere → usually the database: [Database is down](#database-is-down).

**Fix**: roll back the last change if the errors started with a deploy
(Kubernetes: `kubectl -n secpipe rollout undo deployment/api`); otherwise fix the cause found above.

**Verify**: `api:error_ratio:rate5m` goes back under 0.001, and the alert resolves on its own once the
short window (5 m or 30 m) is clean.

## API returns 503 (pool exhausted)

Alert `DbPoolExhausted` (ticket): requests waited `API_DB_POOL_TIMEOUT_SECONDS` for a database
connection and were answered `503` with `Retry-After: 1`. Clients should retry; nothing is lost, but
users see errors.

**Check**

```promql
db_pool_in_use                                                   # stuck at db_pool_size?
histogram_quantile(0.95, sum by (le) (rate(db_pool_wait_seconds_bucket[5m])))
sum by (route) (rate(http_requests_total[5m]))                   # a traffic spike?
```

* A traffic spike with normal query times → not enough capacity: add API instances (Kubernetes:
  `kubectl -n secpipe scale deployment/api --replicas=3`). Keep instances × `API_DB_POOL_SIZE` below
  PostgreSQL's `max_connections` (default 100).
* Normal traffic but connections held for long → slow queries; look for them:

```bash
docker compose exec postgres sh -c 'psql -U "$POSTGRES_USER" -d security_logs -c \
  "SELECT pid, now() - query_start AS running, state, left(query, 80) FROM pg_stat_activity
   WHERE datname = '\''security_logs'\'' AND state <> '\''idle'\'' ORDER BY running DESC"'
```

**Fix**: scale out for a spike; for a runaway query, `SELECT pg_cancel_backend(<pid>);` and fix the
query. Raising `API_DB_POOL_SIZE` only helps if PostgreSQL has connections and CPU to spare.

**Verify**: `increase(db_pool_timeouts_total[5m])` back to 0 and `db_pool_in_use` below the pool size.

## API is slow

Alerts `ApiLatencyFastBurn` (page) / `ApiLatencySlowBurn` (ticket): more than the 5% budget of
`GET /v1/alerts` requests take over 200 ms.

**Check**, in order, to find where the time goes (the method of the analysis in docs/slo.md):

1. Server time vs client time: `api:latency_p95_seconds:rate5m`. If the server is fast and clients
   are slow, the problem is in front of the API (network, proxy, client).
2. Waiting for connections: the pool-wait p95 above. High wait → see the 503 section.
3. The query itself: run it with `EXPLAIN ANALYZE` (in `src/secpipe/api/repository.py`). A sequential
   scan on `alerts` means an index is missing or unused: `\d alerts` should list `idx_alerts_page`.
4. CPU: if all of the above are fast, the process is CPU-bound; profile one request
   (`python -m cProfile`) as in docs/slo.md, or add instances.

**Fix**: the cause found above. **Verify**: `api:slow_ratio:rate5m` back under 0.05.

## Database is down

Symptoms: `/health` returns 503 while `/livez` returns 200 (by design: the API stays alive and simply
stops being ready); Airflow tasks fail; Grafana panels show errors.

**Check**

```bash
docker compose ps postgres
docker compose logs --tail 50 postgres         # "No space left on device"? "database system is shut down"?
df -h
```

Kubernetes: `kubectl -n secpipe get pod postgres-0` and `kubectl -n secpipe get pvc`.

**Fix**: free disk space if that is the cause, then `docker compose up -d postgres`. The API recovers by
itself as connections succeed again; Kubernetes puts pods back in the Service as readiness passes. Data
lives in the `pgdata` volume (Kubernetes: the `data-postgres-0` PersistentVolumeClaim) and survives
restarts. **Never** run `docker compose down -v` to fix this: `-v` deletes the volume and all data.

**Verify**: `/health` returns ok, then re-run any Airflow runs that failed meanwhile (next section).
Re-running is safe: loads are idempotent.

## Airflow task fails

Symptom: a red task in the `security_threat_detection_pipeline` DAG. Each task retries twice, two
minutes apart, before it turns red, so a short outage heals itself.

**Check**: in Airflow, click the red task → **Logs**. Common causes:

| Log says | Cause | Fix |
| --- | --- | --- |
| `PermissionError: ... /opt/airflow/data/...` | `./data` is owned by root, Airflow runs as uid 50000 | `sudo mkdir -p data/incoming data/archive && sudo chmod -R a+rwX data` (Codespaces does this on start) |
| `psycopg2.OperationalError` | database down | [Database is down](#database-is-down) |
| `Could not read served logs: 403` (in the UI, instead of logs) | webserver and scheduler use different secret keys | set `AIRFLOW_SECRET_KEY` in `.env`, then `docker compose up -d` |

**Fix** the cause, then in the DAG run click the task → **Clear** to run it and its downstream tasks
again. Re-running is safe: `ingest` skips lines already loaded (SHA-256 event hash) and `detect` upserts
alerts by (type, entity, window start).

**Verify**: all tasks dark green; `docker compose logs airflow-scheduler | grep -i error` quiet.

## Cannot log in to Airflow

Symptom: **Invalid login** with the credentials from `.env`.

**Check** without a browser, so typing errors are ruled out:

```bash
docker compose exec airflow-webserver airflow users list      # is there an admin?
grep AIRFLOW_ADMIN .env
```

**Fix**: `airflow-init` re-creates the admin from `.env` on every start, so
`docker compose up -d --force-recreate airflow-init` and then `docker compose restart airflow-webserver`
resets it. After many failed attempts Airflow rate-limits logins for a minute; the restart clears that.

**Verify**: log in with the password copied from `.env` (select from after `=` to the end of the line).

## Threat intel lookups fail

Symptom: alerts have no reputation data (`abuse_score`, `country` empty); `enrich` logs
`AbuseIPDB lookup failed for ...` or `ip-api lookup failed for ...`.

This never fails the pipeline: detection does not depend on enrichment. AbuseIPDB is tried first, then
the free ip-api.com fallback unless `ENABLE_IP_API_FALLBACK=false`; successful results are cached for
`REPUTATION_TTL_HOURS`.

**Check**: `docker compose logs airflow-scheduler | grep -E "AbuseIPDB|ip-api"`. HTTP 401 means the
`ABUSEIPDB_API_KEY` is wrong or revoked; 429 means the daily quota is used up.

**Fix**: rotate the key in `.env` (never commit it), or wait for the quota to reset. IPs that failed are
retried on the next hourly run because nothing was cached for them.

## Equipment link lost

Symptom: `equipment-host` logs `HSMS link lost; exiting so the host restarts with a clean session`.

This is expected when the tool restarts or the network drops. The host exits on purpose (secsgem 0.3
cannot recover a dropped session in-process: its GEM state stays COMMUNICATING and alarms on the
restarted tool would never be re-enabled), and `restart: unless-stopped` starts a clean host.

**Check**: `docker inspect -f '{{.RestartCount}}' $(docker compose ps -q equipment-host)`. A few
restarts around a tool restart are normal; a count climbing every few seconds means the tool is
unreachable: `docker compose logs --tail 20 equipment-sim`.

**Verify**: `docker compose logs --since 2m equipment-host | grep "communicating,"` shows
`ETCH-01: communicating, 4 alarms enabled, ...`, and new `equipment_events` rows arrive.

## Re-processing a day of logs

Because every load is idempotent, re-processing is the same as processing:

* PostgreSQL: copy the files back into `data/incoming/` and run the DAG (or
  `docker compose exec airflow-scheduler python -m secpipe run`). Already-loaded lines are skipped.
* Spark lake: `python -m secpipe.spark_jobs --input <files> --output data/lake` overwrites only the
  `event_date` partitions present in the input.

## Kubernetes deployment problems

```bash
kubectl -n secpipe get pods
kubectl -n secpipe describe pod <name>        # Events at the bottom: image pull, probes, OOMKilled
kubectl -n secpipe logs <name> --previous     # logs of the crashed container
```

| Status | Usual cause |
| --- | --- |
| `ErrImagePull` / `ImagePullBackOff` for `secpipe-api:local` | image not loaded into the cluster: `KIND_CLUSTER=<name> k8s/deploy.sh` builds and loads it |
| `CreateContainerConfigError` | the `secpipe-secrets` Secret is missing: `k8s/deploy.sh` creates it |
| Running but `0/1 READY` | readiness (`/health`) fails: the database is not ready yet, or wrong credentials |
| `OOMKilled` | raise `resources.limits.memory` in `k8s/api.yaml` |
| Prometheus shows fewer API targets than pods | RBAC: `kubectl -n secpipe auth can-i list endpoints --as=system:serviceaccount:secpipe:prometheus` must say `yes` |
