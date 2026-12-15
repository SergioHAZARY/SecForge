#!/usr/bin/env sh
# Génère .env à partir de .env.example avec des secrets aléatoires (32+ octets d'entropie).
set -eu
cd "$(dirname "$0")/.."
if [ -f .env ] && [ "${FORCE:-0}" != "1" ]; then
  echo ".env existe déjà (FORCE=1 pour régénérer)." >&2
  exit 0
fi
rand() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c "$1"; }
PG=$(rand 32); RD=$(rand 32); JWT=$(rand 64); GF=$(rand 24); MT=$(rand 40)
sed -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=${PG}|" \
    -e "s|^REDIS_PASSWORD=.*|REDIS_PASSWORD=${RD}|" \
    -e "s|^SECFORGE_JWT_SECRET=.*|SECFORGE_JWT_SECRET=${JWT}|" \
    -e "s|^GRAFANA_ADMIN_PASSWORD=.*|GRAFANA_ADMIN_PASSWORD=${GF}|" \
    -e "s|^SECFORGE_METRICS_TOKEN=.*|SECFORGE_METRICS_TOKEN=${MT}|" \
    .env.example > .env
chmod 600 .env
# Jeton de scrape Prometheus (fichier monté en lecture seule, ignoré par Git)
umask 077 && printf '%s' "$MT" > deploy/monitoring/metrics_token
echo ".env généré (permissions 600)."
