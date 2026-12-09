#!/usr/bin/env bash
# Runs on every codespace start.
set -euo pipefail
cd "$(dirname "$0")/.."

# Airflow runs as its own user (uid 50000) and writes simulated logs to ./data. If Docker created
# ./data for the bind mount, it is owned by root and Airflow's tasks fail with PermissionError.
mkdir -p data/incoming data/archive 2>/dev/null || sudo mkdir -p data/incoming data/archive
sudo chmod -R a+rwX data

# .env files made before AIRFLOW_SECRET_KEY existed: add one, so Airflow keeps sessions across restarts.
if ! grep -q '^AIRFLOW_SECRET_KEY=' .env; then
  echo "AIRFLOW_SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')" >> .env
fi

docker compose up -d --build
