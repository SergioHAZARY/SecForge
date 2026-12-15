#!/usr/bin/env sh
# Test de bout en bout : pile docker compose complète + CLI sur un dépôt public volontairement vulnérable.
# Critère : l'analyse aboutit et produit des findings d'au moins 4 catégories de scanners.
set -eu
cd "$(dirname "$0")/.."
REPO="${E2E_REPO:-https://github.com/OWASP/NodeGoat.git}"
EMAIL="e2e-admin@secforge.io"
PASSWORD="E2e-$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 20)!"
mkdir -p reports && ./scripts/gen-env.sh
docker compose up -d --build
echo "Attente de l'API…"
for _ in $(seq 1 60); do curl -fsS http://localhost:8080/healthz >/dev/null 2>&1 && break; sleep 3; done
curl -fsS -X POST http://localhost:8080/api/v1/auth/register -H 'Content-Type: application/json' \
  -d "{\"email\":\"$EMAIL\",\"password\":\"$PASSWORD\"}" >/dev/null || true
cd cli && uv sync --frozen --quiet
export SECFORGE_URL=http://localhost:8080 SECFORGE_EMAIL="$EMAIL" SECFORGE_PASSWORD="$PASSWORD"
uv run secforge scan "$REPO" --fail-on INFO --no-fail-on-gate -f json -o ../reports/e2e.json || code=$?
python3 - <<'PY'
import json, sys
report = json.load(open("../reports/e2e.json"))
cats = {k for k, v in report["scan"]["category_counts"].items() if v}
print("catégories :", sorted(cats), "| findings :", len(report["findings"]))
sys.exit(0 if len(cats) >= 4 else 1)
PY
echo "E2E OK (code CLI ${code:-0} : findings présents comme attendu)."
