#!/usr/bin/env bash
# Deploy the API, PostgreSQL and Prometheus to the current kubectl context.
#
#   KIND_CLUSTER=secpipe k8s/deploy.sh     # local kind cluster: builds the image and loads it
#   k8s/deploy.sh                          # any cluster that can already pull secpipe-api:local
#
# Secrets: an existing secpipe-secrets Secret is kept (PostgreSQL's data was initialised with
# its password). Otherwise one is created from POSTGRES_USER / POSTGRES_PASSWORD / API_KEYS in
# the environment, or from random values.
set -euo pipefail
cd "$(dirname "$0")/.."
NS=secpipe

if [ -n "${KIND_CLUSTER:-}" ]; then
  docker build -f Dockerfile.api -t secpipe-api:local .
  kind load docker-image secpipe-api:local --name "$KIND_CLUSTER"
fi

kubectl apply -f k8s/namespace.yaml

rand() { python3 -c 'import secrets; print(secrets.token_hex(16))'; }
if ! kubectl -n "$NS" get secret secpipe-secrets >/dev/null 2>&1; then
  kubectl -n "$NS" create secret generic secpipe-secrets \
    --from-literal=POSTGRES_USER="${POSTGRES_USER:-secpipe}" \
    --from-literal=POSTGRES_PASSWORD="${POSTGRES_PASSWORD:-$(rand)}" \
    --from-literal=API_KEYS="${API_KEYS:-analyst:$(rand)}"
  echo "Created secret secpipe-secrets"
fi

# Prometheus: the Kubernetes scrape config plus the same SLO rules Docker Compose uses.
kubectl -n "$NS" create configmap prometheus-config \
  --from-file=prometheus.yml=k8s/prometheus-k8s.yml \
  --from-file=slo_rules.yml=prometheus/slo_rules.yml \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl apply -k k8s/
# A changed ConfigMap is not reloaded by a running Prometheus; restart it so it picks up edits.
kubectl -n "$NS" rollout restart deployment/prometheus

kubectl -n "$NS" rollout status statefulset/postgres --timeout=180s
kubectl -n "$NS" rollout status deployment/api --timeout=180s
kubectl -n "$NS" rollout status deployment/prometheus --timeout=120s

echo
echo "Deployed. Try it:"
echo "  kubectl -n $NS port-forward svc/api 8000:8000"
echo "  API key: kubectl -n $NS get secret secpipe-secrets -o jsonpath='{.data.API_KEYS}' | base64 -d"
