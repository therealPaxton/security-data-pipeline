#!/usr/bin/env bash
# Create .env from the template with fresh random secrets (never committed: .env is in .gitignore).
set -euo pipefail
cd "$(dirname "$0")/.."

if [ ! -f .env ]; then
  rand() { python3 -c 'import secrets; print(secrets.token_urlsafe(24))'; }
  cp .env.example .env
  # Each change-me gets its own random value.
  while grep -q 'change-me' .env; do
    sed -i "0,/change-me/s//$(rand)/" .env
  done
  sed -i "s|^API_KEYS=.*|API_KEYS=analyst:$(rand)|" .env
  echo "Created .env with random passwords. See them with: cat .env"
fi

pip install --quiet -r requirements-dev.txt
