# Correction automatique (pull requests)

SecForge peut corriger lui-même une partie des failles qu'il détecte. Il ne pousse **jamais** sur la
branche principale : il ouvre une **pull request** sur le dépôt analysé, que vous relisez puis fusionnez.

## Fonctionnement

1. Dans une analyse terminée, cliquez **« Corriger automatiquement »** (toute l'analyse) ou, dans la
   fiche d'un finding marqué d'une clé à molette, **« Corriger automatiquement ce finding »**.
2. L'API enregistre la demande (statut `queued`, journal d'audit `remediation_requested`) et déclenche le
   workflow `scan-executor.yml` avec l'entrée `remediation_id`.
3. Le workflow s'authentifie auprès de l'API par jeton OIDC GitHub (aucun secret partagé), récupère la
   liste des corrections, clone le dépôt, applique les correctifs sûrs, crée la branche
   `secforge/fix-<id>` et ouvre la pull request.
4. Le résultat (lien de la PR, corrections appliquées / ignorées et leur raison) s'affiche dans la section
   **« Corrections automatiques »** de l'analyse.

Une seule correction à la fois par analyse. Seuls les findings `open` ou `triaged` sont pris en compte.

## Ce qui est corrigé

| Type | Findings visés | Correctif |
|---|---|---|
| `npm_audit_fix` | Dépendances npm vulnérables (`package-lock.json`, `npm-shrinkwrap.json`) | `npm audit fix --package-lock-only --ignore-scripts` dans un conteneur Node (aucun script du dépôt n'est exécuté) |
| `pip_pin` | Dépendances Python dans `requirements*.txt` avec une version corrigée connue | `paquet==version_corrigée` |
| `gha_pin` | Actions GitHub non épinglées (règles Semgrep `github-actions-mutable-action-tag`, `third-party-action-not-pinned-to-commit-sha`) | `uses: owner/action@<sha> # <tag>` (SHA résolu par `git ls-remote`) |
| `dependabot_cooldown` | `dependabot.yml` sans délai (`dependabot-missing-cooldown`) | ajout de `cooldown: default-days: 7` |

**Non corrigé automatiquement**, volontairement : code applicatif (SAST), secrets, images de base Docker,
IaC. Ces changements demandent un jugement humain ; la fiche du finding donne la remédiation à appliquer.
Un secret détecté doit être **révoqué**, pas seulement retiré du code.

## Mise en place (une seule fois)

Le jeton d'écriture n'est **jamais** stocké dans SecForge ni dans sa base : il vit uniquement dans les
secrets GitHub Actions du dépôt SecForge.

1. GitHub → **Settings → Developer settings → Personal access tokens → Fine-grained tokens →
   Generate new token**.
   - *Repository access* : **Only select repositories** → uniquement les dépôts que vous analysez.
   - *Permissions* : **Contents : Read and write**, **Pull requests : Read and write** (et
     **Workflows : Read and write** si vous voulez que SecForge épingle les actions de
     `.github/workflows/`).
   - Durée : la plus courte acceptable (90 jours par exemple).
2. Dépôt `SergioHAZARY/SecForge` → **Settings → Secrets and variables → Actions → New repository
   secret** : nom `SECFORGE_FIX_TOKEN`, valeur = le jeton créé.
3. L'API doit tourner avec `SECFORGE_EXECUTOR=github` et `SECFORGE_GITHUB_DISPATCH_TOKEN` (sinon la
   correction reste en attente jusqu'au passage quotidien du workflow, qui ne traite que les scans).

Sans `SECFORGE_FIX_TOKEN`, la demande passe en `failed` avec un message renvoyant à cette page.

## Dépôts privés

Le même secret `SECFORGE_FIX_TOKEN` sert aussi à **cloner les dépôts privés** au moment de l'analyse
(variable `SECFORGE_GITHUB_CLONE_TOKEN` de l'exécuteur). Pour analyser un nouveau dépôt privé, ajoutez-le à la
liste *Repository access* du jeton (GitHub → Settings → Developer settings → Fine-grained tokens →
« SecForge - corrections automatiques » → Edit) : aucun secret à recoller.

Le jeton n'est envoyé qu'à `https://github.com/`, en en-tête HTTP de git ; il n'est écrit ni dans l'URL ni
dans `.git/config`, et les scanners n'y ont pas accès. L'API (SnapDeploy) ne le détient jamais. Sans jeton, ou
si le jeton ne couvre pas le dépôt, l'analyse échoue avec le message « dépôt privé ou introuvable ».

## Garde-fous

- Chemins validés : aucun chemin absolu, aucun `..`, aucun lien symbolique suivi hors du dépôt.
- Le jeton est passé à git par en-tête HTTP (jamais dans l'URL ni sur le disque) et masqué dans toute
  erreur remontée à l'API.
- L'API n'accepte de rapport que pour une correction en cours, avec une branche `secforge/fix-<hex8>` et
  une URL de PR `https://github.com/<owner>/<repo>/pull/<n>` ; le tableau de bord revérifie ce format.
- Rate-limiting sur la demande, contrôle d'accès par propriétaire (anti-IDOR), journal d'audit.
