#!/usr/bin/env bash
# Installation de SecForge sur une VM Oracle Cloud « Always Free » (Ubuntu 24.04, Ampere A1 / arm64).
# Usage (sur la VM, en SSH) :
#   curl -fsSLO https://raw.githubusercontent.com/SergioHAZARY/SecForge/main/deploy/oracle/setup-vm.sh
#   sudo bash setup-vm.sh [--domain secforge.mondomaine.fr] [--email admin@mondomaine.fr]
# Sans --domain, l'adresse publique devient https://secforge-<ip>.sslip.io (DNS gratuit, sans compte).
#
# Le script est idempotent. Il : met à jour le système, installe Docker (dépôt officiel), durcit l'hôte
# (pare-feu, fail2ban, mises à jour automatiques), crée l'utilisateur « secforge », génère /opt/secforge/.env
# (secrets aléatoires, jamais commités), démarre Caddy (TLS Let's Encrypt) puis la pile SecForge.
# Il n'enregistre PAS le runner GitHub : la commande, avec votre jeton, est affichée à la fin.
set -euo pipefail

REPO="https://github.com/SergioHAZARY/SecForge.git"
REGISTRY="docker.io/sergiorb2026"
DEPLOY_DIR=/opt/secforge
DOMAIN=""
EMAIL=""
CADDY_IMAGE="caddy:2.10.0-alpine"

while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --email) EMAIL="$2"; shift 2 ;;
    *) echo "Option inconnue : $1" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "Lancez avec sudo." >&2; exit 1; }

log() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }

log "Mise à jour du système et paquets de base"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get -yq upgrade
apt-get -yq install ca-certificates curl git gnupg ufw fail2ban unattended-upgrades auditd \
  iptables-persistent jq

if [ -z "$DOMAIN" ]; then
  IP="$(curl -fsS https://api.ipify.org)"
  DOMAIN="secforge-${IP//./-}.sslip.io"
fi
case "$DOMAIN" in *[!a-zA-Z0-9.-]*|"") echo "Domaine invalide : $DOMAIN" >&2; exit 2 ;; esac
log "Adresse publique : https://$DOMAIN"

log "Installation de Docker (dépôt officiel)"
if ! command -v docker >/dev/null; then
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  . /etc/os-release
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update -q
  apt-get -yq install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi
cat > /etc/docker/daemon.json <<'JSON'
{"live-restore": true, "no-new-privileges": true, "userland-proxy": false,
 "log-driver": "json-file", "log-opts": {"max-size": "10m", "max-file": "3"}}
JSON
systemctl enable --now docker unattended-upgrades fail2ban auditd
systemctl restart docker

log "Pare-feu : seul le port 443 est ouvert (SSH 22 conservé pour l'administration)"
# Les images Ubuntu d'Oracle Cloud embarquent des règles iptables qui rejettent tout sauf SSH :
# on insère l'autorisation du 443 AVANT la règle REJECT, puis on la rend persistante.
if ! iptables -C INPUT -p tcp --dport 443 -m state --state NEW -j ACCEPT 2>/dev/null; then
  reject_line="$(iptables -L INPUT --line-numbers -n | awk '$2=="REJECT"{print $1; exit}')"
  if [ -n "$reject_line" ]; then
    iptables -I INPUT "$reject_line" -p tcp --dport 443 -m state --state NEW -j ACCEPT
  else
    iptables -A INPUT -p tcp --dport 443 -m state --state NEW -j ACCEPT
  fi
fi
netfilter-persistent save >/dev/null
# Pas d'ufw actif en parallèle : il entrerait en conflit avec les règles iptables d'Oracle.

log "Utilisateur de service et répertoire de déploiement"
id secforge >/dev/null 2>&1 || useradd --system --create-home --home-dir /home/secforge --shell /bin/bash secforge
usermod -aG docker secforge
install -d -o secforge -g secforge -m 0750 "$DEPLOY_DIR"
if [ ! -d "$DEPLOY_DIR/src/.git" ]; then
  sudo -u secforge git clone --depth 1 "$REPO" "$DEPLOY_DIR/src"
else
  sudo -u secforge git -C "$DEPLOY_DIR/src" pull --ff-only
fi

log "Génération de .env (secrets aléatoires, conservés sur la VM uniquement)"
if [ ! -f "$DEPLOY_DIR/.env" ]; then
  ( cd "$DEPLOY_DIR/src" && sudo -u secforge ./scripts/gen-env.sh )
  install -o secforge -g secforge -m 0600 "$DEPLOY_DIR/src/.env" "$DEPLOY_DIR/.env"
  rm -f "$DEPLOY_DIR/src/.env"
  sed -i "s#^SECFORGE_CORS_ORIGINS=.*#SECFORGE_CORS_ORIGINS=[\"https://${DOMAIN}\"]#" "$DEPLOY_DIR/.env"
  echo "SECFORGE_REGISTRY=${REGISTRY}" >> "$DEPLOY_DIR/.env"
fi

log "Caddy (TLS automatique Let's Encrypt, en-têtes de sécurité) devant le frontend"
cat > "$DEPLOY_DIR/Caddyfile" <<CADDY
{
	${EMAIL:+email ${EMAIL}}
}
${DOMAIN} {
	tls {
		issuer acme {
			disable_http_challenge
		}
	}
	encode gzip
	header Strict-Transport-Security "max-age=63072000; includeSubDomains"
	reverse_proxy 127.0.0.1:8080
}
CADDY
docker rm -f caddy >/dev/null 2>&1 || true
docker run -d --name caddy --restart unless-stopped --network host \
  --cap-drop ALL --cap-add NET_BIND_SERVICE --read-only --tmpfs /tmp \
  -v "$DEPLOY_DIR/Caddyfile:/etc/caddy/Caddyfile:ro" -v caddy-data:/data -v caddy-config:/config \
  "$CADDY_IMAGE" >/dev/null

log "Premier déploiement de SecForge (images signées « latest » depuis Docker Hub)"
sudo -u secforge env SECFORGE_VERSION=latest SECFORGE_REGISTRY="$REGISTRY" DEPLOY_DIR="$DEPLOY_DIR" \
  "$DEPLOY_DIR/src/deploy/compose/deploy.sh"

ARCH="$(dpkg --print-architecture)"; [ "$ARCH" = "arm64" ] && RARCH=arm64 || RARCH=x64
cat <<EOF

SecForge est en ligne : https://${DOMAIN}
(le certificat TLS est obtenu au premier accès ; le premier compte créé devient administrateur)

Si la page ne répond pas : Oracle Cloud → Networking → Virtual Cloud Networks → votre VCN → Security Lists
→ Default → Add Ingress Rule : source 0.0.0.0/0, TCP, port de destination 443.

Dernière étape, pour la mise à jour automatique à chaque git push :
 1. GitHub → SecForge → Settings → Actions → Runners → « New self-hosted runner » → Linux / ${RARCH}
    et copiez le jeton affiché (--token ...).
 2. Sur cette VM :
      sudo -iu secforge
      mkdir -p ~/actions-runner && cd ~/actions-runner
      # collez les lignes « Download » (curl + tar) affichées par GitHub, puis :
      ./config.sh --url https://github.com/SergioHAZARY/SecForge --token <JETON> \\
                  --labels secforge-prod --name oracle-secforge --unattended
      exit
      cd /home/secforge/actions-runner && sudo ./svc.sh install secforge && sudo ./svc.sh start
 3. GitHub → Settings → Secrets and variables → Actions → Variables : DEPLOY_ENABLED = true
EOF
