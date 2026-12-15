# SecForge

Plateforme DevSecOps auto-hébergeable : analyse de dépôts Git (SAST, secrets, SCA, IaC, image, SBOM)
et module SOC (détection, triage N1/N2/N3, incidents, threat hunting, MITRE ATT&CK).

> Phase 1 — Fondations : monorepo, docker-compose (db + redis + api + worker + front), modèles et
> migrations, `.env.example`, CI squelette. Le README complet arrive en phase 9.

```sh
make env   # génère .env avec des secrets aléatoires
make up    # construit et démarre la pile
```
