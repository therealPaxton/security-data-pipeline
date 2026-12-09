#!/usr/bin/env bash
# Runs on every codespace start.
set -euo pipefail
cd "$(dirname "$0")/.."

# Airflow runs as its own user (uid 50000) and writes simulated logs to ./data. If Docker created
# ./data for the bind mount, it is owned by root and Airflow's tasks fail with PermissionError.
mkdir -p data/incoming data/processed 2>/dev/null || sudo mkdir -p data/incoming data/processed
sudo chmod -R a+rwX data

docker compose up -d --build
