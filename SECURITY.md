# Sécurité de SecForge

## Signaler une vulnérabilité

Merci de **ne pas** ouvrir d'issue publique. Utilisez « Report a vulnerability » (GitHub Security Advisories)
du dépôt. Accusé de réception sous 72 h, correctif visé sous 30 jours pour une sévérité élevée.

## Modèle de menace (STRIDE, résumé)

| Menace | Vecteur | Contrôles |
|---|---|---|
| **SSRF** via l'URL de dépôt | `file://`, IP privées, métadonnées cloud, DNS rebinding | schémas `https`/`git` seuls, refus des IP littérales et noms internes, résolution DNS → toutes les IP doivent être publiques, **épinglage de l'IP validée** (`http.curloptResolve`), pas de redirection HTTP, liste blanche d'hôtes optionnelle, IMDSv2 hop-limit 1, réseau scanners isolé |
| **Injection de commande / d'options Git** | URL ou ref commençant par `-`, `ext::`, caractères de contrôle | validation stricte, `--` avant l'URL, `protocol.allow=never` + liste blanche, `core.hooksPath=/dev/null`, `core.symlinks=false`, `transfer.fsckObjects` |
| **Code malveillant dans le dépôt analysé** | hooks, scripts d'installation, Dockerfile piégé | rien n'est exécuté : pip-audit `--no-deps --disable-pip`, npm audit `--package-lock-only` + `ignore-scripts`, images de base analysées depuis le registre (pas de `docker build` par défaut) ; conteneurs non-root, `cap_drop ALL`, `no-new-privileges`, FS en lecture seule, limites CPU/mémoire/PIDs, délai max, workspace monté en lecture seule |
| **Évasion vers l'hôte** | socket Docker | jamais montée dans l'API/worker ; proxy filtrant (containers/images uniquement, ni exec ni build ni volumes) sur un réseau interne |
| **Vol de session** | XSS, rejeu de refresh token | CSP stricte (`script-src 'self'`), access token en mémoire seulement, refresh token en sessionStorage, rotation à chaque usage, **détection de réutilisation → révocation de la famille**, révocation au changement de mot de passe |
| **Force brute / énumération** | /auth/login | Argon2id (m=64 MiB, t=3), temps constant (hash factice), message générique, rate-limiting applicatif (Redis) + nginx, et **SecForge se surveille lui-même** (règle `secforge-login-bruteforce`) |
| **IDOR** | accès aux scans d'autrui | contrôle d'appartenance systématique, réponse 404 (pas 403) |
| **Fuite de secrets** | sorties d'outils, logs | Gitleaks `--redact`, champs `Secret`/`Match` supprimés de la sortie brute, aucun secret dans l'image ni le dépôt (`.env` généré, `.gitignore`, Gitleaks en CI sur tout l'historique) |
| **ReDoS** via règles SOC | regex fournies par N3 | longueur bornée, refus des quantificateurs imbriqués, validation avant enregistrement |
| **Chaîne d'approvisionnement** | dépendances, images, actions CI | lockfiles (uv, pnpm), actions épinglées par SHA, images signées cosign (keyless OIDC) vérifiées avant déploiement, SBOM CycloneDX attesté, Renovate, self-scan hebdomadaire |

## Contrôles de la plateforme

- Images **distroless non-root** (UID 65532), multi-stage, `HEALTHCHECK` (sonde HTTP statique, sans shell),
  FS racine en lecture seule, capabilities supprimées.
- En-têtes : CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, COOP/CORP, HSTS en prod.
- Journalisation JSON structurée (compatible SIEM) + journal d'audit en base.
- Pipeline : self-scan Semgrep / Gitleaks / Trivy / Checkov, scan d'image, échec sur CRITICAL, exceptions
  documentées avec échéance (`.trivyignore.yaml`).

## Exceptions de risque acceptées

| ID | Périmètre | Justification | Échéance |
|---|---|---|---|
| AVD-AWS-0104 | `infra/terraform/main.tf` | egress Internet requis pour cloner les dépôts et télécharger les bases CVE ; compensé par ports restreints, IMDSv2, isolation réseau, flow logs | 2027-06-30 |

## Bonnes pratiques d'exploitation

1. Ne jamais coller de jeton dans un chat, un ticket ou un fichier versionné ; un jeton exposé doit être révoqué.
2. Restreindre `SECFORGE_ALLOWED_GIT_HOSTS` aux forges de l'entreprise.
3. Désactiver l'inscription publique (`SECFORGE_ALLOW_REGISTRATION=false`) après création des comptes.
4. Placer l'interface derrière un VPN / SSO, TLS obligatoire (Caddy ou Ingress + cert-manager).
