#!/usr/bin/env sh
# Déploiement (exécuté par le runner auto-hébergé « secforge-prod » ou manuellement sur l'hôte).
# - copie la configuration compose versionnée dans $DEPLOY_DIR (le .env de prod y reste, jamais commité) ;
# - tire les images signées du commit ($SECFORGE_VERSION), applique les migrations, redémarre sans coupure longue ;
# - vérifie la santé, et revient à la version précédente en cas d'échec.
set -eu
: "${SECFORGE_VERSION:?SECFORGE_VERSION requis (ex. sha-<commit>)}"
: "${SECFORGE_REGISTRY:=docker.io/sergiorb2026}"
: "${DEPLOY_DIR:=/opt/secforge}"
SRC="$(cd "$(dirname "$0")/../.." && pwd)"

mkdir -p "$DEPLOY_DIR/deploy"
cp "$SRC/docker-compose.yml" "$SRC/deploy/compose/docker-compose.prod.yml" "$DEPLOY_DIR/"
cp -r "$SRC/deploy/monitoring" "$DEPLOY_DIR/deploy/"
cd "$DEPLOY_DIR"
[ -f .env ] || { echo "Créez $DEPLOY_DIR/.env (scripts/gen-env.sh) avant le premier déploiement." >&2; exit 1; }

PREVIOUS="$(cat .deployed-version 2>/dev/null || echo '')"
export SECFORGE_VERSION SECFORGE_REGISTRY
COMPOSE="docker compose -f docker-compose.yml -f docker-compose.prod.yml"

$COMPOSE pull --quiet
$COMPOSE up -d --remove-orphans --wait --wait-timeout 180 || {
  echo "Échec du déploiement de $SECFORGE_VERSION" >&2
  if [ -n "$PREVIOUS" ]; then
    echo "Retour arrière vers $PREVIOUS" >&2
    SECFORGE_VERSION="$PREVIOUS" $COMPOSE up -d --remove-orphans --wait --wait-timeout 180
  fi
  exit 1
}
echo "$SECFORGE_VERSION" > .deployed-version
docker image prune -f --filter "label=org.opencontainers.image.title" >/dev/null 2>&1 || true
echo "SecForge $SECFORGE_VERSION déployé."
