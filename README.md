# SecForge

**Plateforme DevSecOps auto-hébergeable d'analyse de dépôts Git + centre des opérations de sécurité (SOC).**
Vous fournissez l'URL d'un dépôt : SecForge le clone dans un espace éphémère, lance une batterie de
scanners **en parallèle** (chacun dans son conteneur durci), normalise et déduplique les résultats, calcule
un score de risque et une *security gate*, puis présente le tout dans un tableau de bord consolidé — un
mini-DefectDojo / mini-GitHub Advanced Security, doublé d'un SOC N1/N2/N3 aligné MITRE ATT&CK.

![Démo SecForge](docs/secforge-demo.gif)

| | |
|---|---|
| **Scanners** | Semgrep (SAST) · Gitleaks (secrets) · Trivy fs/config/image · pip-audit · npm audit · Checkov (IaC) · Syft → SBOM CycloneDX |
| **Résultats** | modèle de finding normalisé, empreinte stable, dédup inter-outils, OWASP Top 10 2021, score 0-100, gates *Passed/Warning/Failed/Blocked/Exception*, tendance nouveaux/résolus/persistants |
| **Triage** | faux positif / risque accepté (avec échéance) / corrigé, justification obligatoire, piste d'audit, décisions héritées par les scans suivants |
| **Correction automatique** | bouton « Corriger automatiquement » : GitHub Actions ouvre une pull request sur le dépôt (dépendances npm/pip, actions épinglées par SHA, cooldown Dependabot) — voir [docs/REMEDIATION.md](docs/REMEDIATION.md) |
| **Exports** | JSON · SARIF 2.1.0 (GitHub Code Scanning) · HTML · PDF · SBOM CycloneDX |
| **SOC** | ingestion de journaux (auth.log, Apache/Nginx, iptables, Sysmon, ECS), 20 règles Sigma-lite, alertes N1, incidents N2 (NIST 800-61, playbooks, IoC, chronologie), règles & threat hunting N3, matrice de confusion, MTTA/MTTR, couverture ATT&CK, veille CISA KEV |
| **Interface** | React (template shadcn-admin), **mode sombre**, **FR/EN**, temps quasi réel |
| **CLI** | `secforge scan|report|status|findings|login|soc ingest`, codes de sortie pour la CI |
| **Livraison** | images distroless non-root signées (cosign), SBOM attesté, pipeline GitHub Actions avec self-scan, déploiement continu, Terraform (AWS) et Helm (K8s), Prometheus/Grafana |

Instance personnelle en ligne (gratuite) : **https://secforge-cybsec.web.app** — interface Firebase Hosting,
API sur SnapDeploy, base Supabase, scanners exécutés par GitHub Actions (voir [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#4-hébergement-gratuit-sans-carte-bancaire-instance-en-production)).

## Démarrage rapide (Docker uniquement)

```sh
git clone https://github.com/SergioHAZARY/SecForge.git && cd SecForge
make up          # = ./scripts/gen-env.sh (secrets aléatoires dans .env) + docker compose up -d --build
# → http://localhost:8080 : le premier compte créé devient administrateur (SOC N3)
```

Aucun scanner n'est installé sur l'hôte : le worker les lance via un **proxy filtrant de la socket Docker**
(jamais la socket brute), sur un réseau dédié isolé des services internes.

Monitoring optionnel : `docker compose --profile monitoring up -d` → Grafana sur http://localhost:3000.

## CLI et intégration continue

```sh
pip install ./cli
secforge login --url https://secforge.mondomaine.fr
secforge scan https://github.com/OWASP/NodeGoat.git --fail-on HIGH -f sarif -o secforge.sarif
```

Codes de sortie : `0` OK · `1` seuil dépassé ou gate *failed/blocked* · `2` erreur · `3` authentification.
En CI, utilisez `SECFORGE_URL`, `SECFORGE_EMAIL`, `SECFORGE_PASSWORD` (secrets du pipeline).

## Développement

| Commande | Rôle |
|---|---|
| `make test` | tests backend (PostgreSQL ou SQLite) + CLI + frontend |
| `make lint` | ruff, mypy, eslint, tsc |
| `make up` / `make down` | pile complète |
| `make scan-self` | SecForge s'analyse avec son propre moteur (échec si CRITICAL ou secret) |
| `make e2e` | pile + CLI sur un dépôt public volontairement vulnérable (≥ 4 catégories attendues) |

Sans Docker, pour explorer l'interface : `backend/scripts/seed_demo.py` peuple une base avec un scan du
dépôt `demo/vulnerable-app` (sorties réelles des scanners figées) et des journaux d'attaque.

```
backend/   API FastAPI, moteur de scan, SOC, worker arq, migrations Alembic, tests (128, couverture 93 %)
frontend/  React 19 + TanStack Router/Query + Tailwind (template shadcn-admin), i18n FR/EN
cli/       CLI Typer « secforge »
deploy/    Dockerfiles distroless, nginx, compose de prod, Helm, Prometheus/Grafana
infra/     Terraform (VM AWS durcie + docker compose)
demo/      dépôt volontairement vulnérable (secrets factices) pour la démo et l'e2e
docs/      architecture, sécurité, déploiement & CI/CD, SOC, captures
```

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — composants, flux d'un scan, modèle de données, choix techniques
- [SECURITY.md](SECURITY.md) — modèle de menace, contrôles, signalement de vulnérabilité
- [docs/REMEDIATION.md](docs/REMEDIATION.md) — correction automatique par pull request (mise en place du jeton)
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) — compose, CI/CD GitHub Actions + Docker Hub, déploiement continu, Terraform, Helm
- [docs/SOC.md](docs/SOC.md) — niveaux N1/N2/N3, règles de détection, playbooks, métriques

## Licence

MIT — voir [LICENSE](LICENSE). Interface construite à partir de
[shadcn-admin](https://github.com/satnaing/shadcn-admin) (© Sat Naing, MIT).
