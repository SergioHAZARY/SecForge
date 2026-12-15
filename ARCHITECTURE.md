# Architecture de SecForge

## Vue d'ensemble

```mermaid
flowchart LR
  U[Utilisateur / CI] -->|HTTPS| F[frontend<br/>nginx distroless<br/>SPA + CSP stricte]
  CLI[CLI secforge] -->|HTTPS| F
  F -->|/api| A[api<br/>FastAPI async]
  A --> DB[(PostgreSQL 16)]
  A -->|file de jobs| R[(Redis)]
  W[worker arq] --> R
  W --> DB
  W -->|API Docker filtrée| P[docker-socket-proxy]
  P --> S1[[git clone]]
  P --> S2[[Semgrep]] & S3[[Gitleaks]] & S4[[Trivy]] & S5[[Checkov]] & S6[[pip-audit / npm audit]] & S7[[Syft]]
  S1 & S2 & S3 & S4 & S5 & S6 & S7 --- V[(volume workspaces<br/>éphémère)]
  M[Prometheus] -->|/api/v1/metrics| A
  G[Grafana] --> M
```

Réseaux compose : `backend` (interne, sans Internet : api, worker, db, redis), `scanctl` (interne : worker ↔
proxy Docker), `edge` (exposition : frontend, api, monitoring), `secforge-scanners` (sortie Internet pour les
conteneurs d'outils, **aucun** service SecForge n'y est attaché).

## Flux d'un scan

```mermaid
sequenceDiagram
  participant U as Utilisateur
  participant A as API
  participant Q as Redis (arq)
  participant W as Worker
  participant C as Conteneurs outils
  U->>A: POST /scans {repo_url, ref}
  A->>A: validation anti-SSRF (schéma, hôte, DNS → IP publiques uniquement, ref)
  A->>Q: enqueue run_scan(scan_id)
  A-->>U: 202 Accepted
  Q->>W: run_scan
  W->>W: re-validation URL + workspace éphémère /workspaces/<id>
  W->>C: git clone --depth 1 (protocoles restreints, hooks désactivés, IP épinglée)
  W->>W: détection des écosystèmes (requirements, lockfiles, Dockerfile FROM, IaC)
  par en parallèle (sémaphore)
    W->>C: semgrep / gitleaks / trivy fs / trivy config / checkov
    W->>C: pip-audit, npm audit (par fichier), trivy image (par image de base)
    W->>C: syft → CycloneDX
  end
  W->>W: parse → normalise → empreinte → dédup inter-outils
  W->>W: hérite first_seen + décisions de triage, agrège (OWASP, risque, gate, tendance)
  W->>W: findings critiques → événements SOC → alertes
  W->>W: destruction du workspace
```

## Modèle de données (extrait)

| Table | Rôle |
|---|---|
| `users`, `refresh_tokens` | comptes (Argon2id), rôles, niveau SOC ; refresh tokens hachés, familles de rotation |
| `projects`, `scans`, `scan_tool_runs`, `scan_artifacts` | dépôts, scans (risque, gate, compteurs, tendance), exécution de chaque outil, sorties brutes + SBOM |
| `findings` | modèle normalisé : `id, scan_id, tool, category, severity, title, description, file_path, line, cwe, owasp_top10_2021, package, installed_version, fixed_version, fingerprint, first_seen, last_seen, status, raw_ref` |
| `triage_decisions`, `finding_audit` | décision persistante par (projet, empreinte) avec échéance ; audit immuable |
| `log_events`, `detection_rules`, `alerts` | événements normalisés (≈ ECS), règles Sigma-lite, alertes dédupliquées |
| `incidents`, `incident_tasks`, `observables`, `incident_events` | cas façon TheHive : phases NIST, tâches de playbook, IoC, chronologie |
| `kev_entries`, `audit_log` | catalogue CISA KEV, journal d'audit applicatif |

## Empreinte et déduplication

- **Dépendances / images** : `sha256(catégorie, vulnérabilité canonique (CVE > GHSA > id outil), paquet, version)`
  → la même CVE vue par Trivy et pip-audit fusionne (sévérité max, union des outils).
- **Code / IaC / secrets** : `sha256(catégorie, règle, fichier, contenu normalisé de la ligne)` → stable quand du
  code est inséré au-dessus. Pour les secrets, la valeur n'est **jamais** lue (contexte = règle + position).

## Score, gates, tendance

- Score = `100 × (1 − e^(−Σ poids/50))` avec CRITICAL 10, HIGH 5, MEDIUM 2, LOW 0,5 ; seuls les findings actifs comptent.
- Gate : *blocked* si un secret actif ; *failed* si ≥ seuil (CRITICAL) ; *exception* si seuls des risques acceptés ;
  *warning* si HIGH ; sinon *passed*.
- Tendance : comparaison des empreintes avec le scan terminé précédent du même projet.

## SOC

Le moteur de règles évalue trois types de règles : **match** (sélections + condition booléenne, modificateurs
`contains|startswith|endswith|re|cidr|gte|lte|exists|all`), **threshold** (N occurrences ou N valeurs distinctes
par clé dans une fenêtre glissante) et **beaconing** (régularité des intervalles, écart-type / moyenne).
Les règles `match` s'appliquent à l'ingestion ; les règles à fenêtre à l'ingestion **et** chaque minute (cron arq)
sur les événements récents. Détails : [docs/SOC.md](docs/SOC.md).

## Choix techniques

| Choix | Raison |
|---|---|
| Template shadcn-admin (Vite + React + TanStack) au lieu de Next.js | demande explicite de partir du template fourni ; SPA statique servie par nginx distroless, pas de serveur Node en production |
| arq plutôt que Celery | asynchrone natif, léger, cron intégré |
| Exécution des outils par conteneurs éphémères | aucun binaire sur l'hôte, isolation forte, images épinglées |
| docker-socket-proxy | la socket Docker brute équivaut à root sur l'hôte ; seuls containers/images sont autorisés |
| Runner Kubernetes (Pods éphémères) | pas de Docker-in-Docker privilégié en K8s ; namespace « restricted » + NetworkPolicy |
| Métriques calculées depuis la base | cohérentes quel que soit le nombre de réplicas API/worker |
