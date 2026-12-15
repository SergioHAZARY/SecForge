#!/usr/bin/env sh
# SecForge s'analyse lui-même avec son propre moteur (scanners en conteneurs Docker).
# La démo volontairement vulnérable et les fixtures de tests sont exclues.
# Code de sortie non nul si la security gate est « failed » (CRITICAL) ou « blocked » (secret).
set -eu
cd "$(dirname "$0")/.."
command -v docker >/dev/null || { echo "Docker est requis." >&2; exit 2; }
mkdir -p reports && cd backend
uv sync --frozen --quiet
SECFORGE_JWT_SECRET="${SECFORGE_JWT_SECRET:-local-scan-only-$(date +%s)-not-a-real-secret-000000}" \
SECFORGE_DOCKER_HOST="${SECFORGE_DOCKER_HOST:-}" \
SECFORGE_SEMGREP_CONFIG="${SECFORGE_SEMGREP_CONFIG:-p/default}" \
  uv run python -m app.engine.local_scan .. \
    --exclude demo --exclude backend/tests/fixtures --exclude frontend/node_modules \
    --fail-on "${FAIL_ON:-CRITICAL}" --json ../reports/scan-self.json
