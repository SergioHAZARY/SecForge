# Déploiement & CI/CD

## 1. Local (développement / démo)

```sh
make up                                    # génère .env (secrets aléatoires) puis docker compose up -d --build
docker compose --profile monitoring up -d  # + Prometheus (9090) et Grafana (3000)
make e2e                                   # vérification bout-en-bout avec la CLI
```

`.env` n'est **jamais** versionné. Pour le recréer : `./scripts/gen-env.sh --force`.

## 2. Publier sur GitHub depuis Windows

Depuis `G:\DevSecOps\SecForge\secforge`, dans PowerShell :

```powershell
.\scripts\publish.ps1     # premier lancement : restaure l'historique Git, puis git push vers SergioHAZARY/SecForge
```

Ensuite, le cycle normal est simplement : modifier → `git commit` → `git push` (ou relancer `publish.ps1`,
qui commite et pousse). Chaque push sur `main` déclenche le pipeline ci-dessous.

## 3. Chaîne CI/CD GitHub Actions

```mermaid
flowchart LR
  C[git push main] --> CI[ci.yml<br/>lint · tests · couverture ≥80 % · migrations · helm/kubeconform]
  C --> SEC[security.yml<br/>Semgrep · Gitleaks · Trivy · Checkov<br/>échec si CRITICAL]
  CI & SEC --> B[build images<br/>backend · frontend · pip-audit]
  B --> T[Trivy image + vérif non-root]
  T --> P[push GHCR + Docker Hub]
  P --> S[SBOM CycloneDX + cosign sign/attest]
  S --> D{DEPLOY_ENABLED?}
  D -->|true| R[runner auto-hébergé secforge-prod<br/>cosign verify → deploy.sh → rollback si KO]
  S -->|tag v*| REL[release GitHub + SBOM]
```

| Workflow | Déclencheur | Rôle |
|---|---|---|
| `ci.yml` | pull request, appelé par le pipeline | qualité et tests |
| `security.yml` | pull request, hebdomadaire, appelé par le pipeline | self-scan, résultats SARIF dans *Security → Code scanning* |
| `pipeline.yml` | push sur `main`, tags `v*`, manuel | build → scan → signature → publication → déploiement |

Toutes les actions sont épinglées par SHA, permissions par défaut `contents: read`, Renovate tient les
versions à jour (`renovate.json`).

### Secrets et variables du dépôt (Settings → Secrets and variables → Actions)

| Nom | Type | Valeur | Obligatoire |
|---|---|---|---|
| `DOCKERHUB_USERNAME` | secret | `sergiorb2026` | pour publier sur Docker Hub |
| `DOCKERHUB_TOKEN` | secret | jeton Docker Hub *Read & Write* | pour publier sur Docker Hub (sinon GHCR seul) |
| `DEPLOY_ENABLED` | variable | `true` | pour activer le déploiement continu |
| `SECFORGE_REGISTRY` | variable | `docker.io/sergiorb2026` (défaut, public) ou `ghcr.io/sergiohazary` | non |
| `SECFORGE_DEPLOY_DIR` | variable | `/opt/secforge` (défaut) | non |
| `DOCKERHUB_NAMESPACE` | variable | `sergiorb2026` (défaut) | non |

GHCR n'a besoin d'aucun secret (jeton `GITHUB_TOKEN` du workflow). Les images sont publiées sous
`ghcr.io/sergiohazary/secforge-{backend,frontend}` et `sergiorb2026/secforge-{backend,frontend}`.
Après la première publication, rendez les paquets GHCR publics (ou ajoutez `docker login ghcr.io` sur le serveur).

### Mise à jour automatique à chaque commit

1. Sur le serveur cible (VM Terraform ci-dessous ou toute machine Linux avec Docker) :
   ```sh
   sudo mkdir -p /opt/secforge && sudo chown $USER /opt/secforge && cd /opt/secforge
   curl -fsSLO https://raw.githubusercontent.com/SergioHAZARY/SecForge/main/scripts/gen-env.sh
   bash gen-env.sh            # crée .env (à compléter : SECFORGE_PUBLIC_URL, SECFORGE_ALLOWED_ORIGINS…)
   ```
2. GitHub → Settings → Actions → Runners → *New self-hosted runner* (Linux) : suivez les commandes affichées
   et ajoutez le label **`secforge-prod`** lors de `./config.sh` (`--labels secforge-prod`), puis
   `sudo ./svc.sh install && sudo ./svc.sh start`. Installez `cosign` sur la machine.
3. Créez la variable `DEPLOY_ENABLED=true`.

Désormais, chaque `git push` sur `main` : tests → self-scan → images signées → le runner vérifie la signature
(`cosign verify`, identité = ce workflow) → `deploy/compose/deploy.sh` (pull, migrations, `up --wait`,
**rollback automatique** vers la version précédente si les healthchecks échouent).

## 4. Hébergement gratuit sans carte bancaire (instance en production)

```mermaid
flowchart LR
  B[Navigateur] -->|HTTPS| F[Firebase Hosting<br/>secforge-cybsec.web.app<br/>SPA + CSP]
  B -->|HTTPS /api, CORS| A[SnapDeploy<br/>conteneur secforge-backend<br/>FastAPI, $PORT]
  A -->|Session pooler TLS| D[(Supabase Postgres<br/>RLS, aucun droit anon)]
  G[GitHub Actions<br/>scan-executor.yml] -->|OIDC GitHub| A
  G -->|Docker : clone + scanners| G
```

| Rôle | Service (offre gratuite) | Réglages |
|---|---|---|
| Interface | Firebase Hosting (Spark) | publiée par le job `hosting` du pipeline ; secret `FIREBASE_SERVICE_ACCOUNT`, variable `SECFORGE_API_ORIGIN` |
| API | SnapDeploy (512 Mo, veille après 15 min, 100 h/mois) | image `sergiorb2026/secforge-backend:latest`, port 8000 |
| Base | Supabase (Postgres) | URI « Session pooler » (IPv4) ; migration 0003 = RLS + révocation `anon`/`authenticated` |
| Scanners | GitHub Actions (`scan-executor.yml`) | variable `SECFORGE_API_URL` ; immédiat avec `SECFORGE_GITHUB_DISPATCH_TOKEN`, sinon rattrapage quotidien (cron 05:17 UTC) |

Variables d'environnement de l'API (SnapDeploy) :

| Variable | Valeur | Secret |
|---|---|---|
| `SECFORGE_ENV` | `prod` | |
| `SECFORGE_EXECUTOR` | `github` | |
| `SECFORGE_MIGRATE_ON_STARTUP` | `true` | |
| `SECFORGE_CORS_ORIGINS` | `["https://secforge-cybsec.web.app","https://secforge-cybsec.firebaseapp.com"]` | |
| `SECFORGE_RATE_LIMIT_STORAGE` | `memory://` (une seule instance) | |
| `SECFORGE_REGISTRATION_ALLOWED_EMAILS` | `["votre@adresse"]` : seule cette adresse peut s'inscrire (et devient admin) | |
| `FORWARDED_ALLOW_IPS` | `*` (proxy de la plateforme) | |
| `SECFORGE_DATABASE_URL` | URI Supabase `postgresql://…pooler.supabase.com:5432/postgres` (acceptée telle quelle) | **oui** |
| `SECFORGE_JWT_SECRET` | ≥ 32 caractères aléatoires | **oui** |
| `SECFORGE_GITHUB_DISPATCH_TOKEN` | jeton fine-grained « Actions: read & write » sur le dépôt (optionnel) | **oui** |

Mise à jour : chaque `git push` republie l'interface (Firebase) et l'image ; sur SnapDeploy, un redéploiement
du conteneur (bouton « Retry » ou modification des variables) récupère la nouvelle image `latest`.

## 5. Hébergement gratuit : Oracle Cloud « Always Free » (VM, carte requise)

Coût : **0 €**. La VM ARM Ampere A1 de l'offre Always Free (2 OCPU / 12 Go de RAM depuis juin 2026,
200 Go de disque) fait tourner toute la pile, scanners compris. Les images sont publiées en amd64 **et** arm64.

1. Créez un compte sur https://signup.cloud.oracle.com (carte demandée pour vérification d'identité,
   non débitée sur l'offre Always Free). Choisissez une région d'origine proche (Paris, Francfort…).
2. *Compute → Instances → Create instance* : image **Ubuntu 24.04**, forme **VM.Standard.A1.Flex**
   (2 OCPU, 12 Go), ajoutez votre clé SSH publique. En cas de « Out of capacity », réessayez plus tard
   ou dans un autre domaine de disponibilité.
3. *Networking → Virtual Cloud Networks → (VCN) → Security Lists → Default* : ajoutez une règle
   d'entrée TCP **443** depuis `0.0.0.0/0`.
4. En SSH sur la VM :
   ```sh
   curl -fsSLO https://raw.githubusercontent.com/SergioHAZARY/SecForge/main/deploy/oracle/setup-vm.sh
   sudo bash setup-vm.sh                      # ou : --domain secforge.mondomaine.fr --email vous@...
   ```
   Sans domaine, l'adresse est `https://secforge-<ip>.sslip.io` (DNS gratuit) avec certificat Let's Encrypt.
5. Suivez les instructions affichées pour enregistrer le runner `secforge-prod`, puis créez la variable
   `DEPLOY_ENABLED=true` : chaque `git push` sur `main` redéploie automatiquement la VM.

Option : avec un domaine géré par Cloudflare (offre gratuite), placez le proxy Cloudflare devant la VM
(DNS « proxied ») pour le cache et la protection DDoS ; gardez le mode SSL « Full (strict) ».

## 6. VM AWS avec Terraform

```sh
cd infra/terraform
cp terraform.tfvars.example terraform.tfvars   # région, domaine, CIDR d'administration…
terraform init && terraform plan -out tf.plan && terraform apply tf.plan
```

Crée : VPC dédié + flow logs chiffrés (KMS), groupe de sécurité 443 uniquement, EC2 IMDSv2 (hop limit 1),
EBS chiffré, accès d'administration par **SSM Session Manager** (aucun port SSH), cloud-init qui installe
Docker, ufw et Caddy (TLS automatique). Pointez ensuite le DNS du domaine vers l'IP élastique (`terraform output`).

## 7. Kubernetes (Helm)

```sh
helm upgrade --install secforge deploy/helm/secforge -n secforge --create-namespace \
  -f deploy/helm/secforge/values-example-prod.yaml \
  --set secrets.existingSecret=secforge-secrets
```

- Les scanners tournent dans des **Pods éphémères** d'un namespace dédié (Pod Security « restricted »,
  NetworkPolicy : sortie Internet uniquement, pas d'accès au cluster ni aux métadonnées cloud).
- NetworkPolicy *deny-by-default* dans le namespace applicatif, PDB, limites de ressources, non-root partout.
- Secrets : `existingSecret` (créé par SealedSecrets / External Secrets) recommandé.
- `monitoring.serviceMonitor.enabled=true` avec kube-prometheus-stack ; le dashboard Grafana est livré en ConfigMap.

## 8. Vérifier une image publiée

```sh
cosign verify ghcr.io/sergiohazary/secforge-backend:<version> \
  --certificate-identity-regexp '^https://github.com/SergioHAZARY/SecForge/.github/workflows/pipeline.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify-attestation --type cyclonedx ...   # SBOM attesté
```
