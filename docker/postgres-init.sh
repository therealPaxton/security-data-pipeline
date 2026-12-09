#!/bin/sh
# Runs once, on the first start of an empty Postgres volume.
# Creates the Airflow metadata DB and a read-only role for Grafana.
set -e

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname security_logs <<-EOSQL
    CREATE DATABASE airflow_meta;
    CREATE ROLE grafana_reader LOGIN PASSWORD '${GRAFANA_DB_PASSWORD}';
    GRANT CONNECT ON DATABASE security_logs TO grafana_reader;
    GRANT USAGE ON SCHEMA public TO grafana_reader;
    ALTER DEFAULT PRIVILEGES FOR ROLE "$POSTGRES_USER" IN SCHEMA public
        GRANT SELECT ON TABLES TO grafana_reader;
EOSQL
