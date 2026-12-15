# SOC — guide de l'analyste

SecForge intègre une « tour de contrôle » de sécurité : il collecte des journaux, détecte, qualifie, escalade
et documente les incidents, en suivant le cycle NIST SP 800-61 et le référentiel MITRE ATT&CK.

## Rôles et niveaux

| Niveau | Mission dans SecForge | Écrans |
|---|---|---|
| **N1** — tri | qualifier chaque alerte (vrai positif / faux positif / bénin), s'auto-assigner, appliquer le playbook, escalader | *Alertes (N1)* |
| **N2** — réponse | instruire l'incident : tâches de playbook par phase, observables/IoC, chronologie, statut, TLP, retour d'expérience obligatoire à la clôture, escalade N3 | *Incidents (N2)* |
| **N3** — expertise | écrire/tester/désactiver des règles (avec test sur l'historique avant activation), threat hunting libre, veille CISA KEV | *Règles (N3)*, *Threat hunting (N3)*, *Veille* |

Un administrateur attribue le niveau SOC de chaque utilisateur (*Utilisateurs*). Chaque niveau hérite des droits
des niveaux inférieurs.

## Sources de données

| Source | Format | Exemples d'usage |
|---|---|---|
| `auth.log` / syslog | texte | force brute SSH (Hydra), sudo, cron |
| Apache / Nginx (combined) | texte | SQLi, outils offensifs (sqlmap, Nikto), force brute HTTP |
| iptables / UFW | texte | scans Nmap, scans furtifs XMAS/NULL/FIN |
| Sysmon (Windows) | JSON (une ligne par événement) | PowerShell encodé, injection, persistance Run, Office → shell |
| ECS / JSON générique | JSON | toute source déjà normalisée (Wazuh, Filebeat, Elastic Agent) |
| **SecForge lui-même** | interne | échecs de connexion à la console, secrets et CVE critiques trouvés par les scans |

Ingestion : écran *Ingestion de journaux*, `POST /api/v1/soc/ingest` ou `secforge soc ingest fichier.log --source auth`.

## Règles intégrées (20)

| Identifiant | Détection | Type | Gravité | ATT&CK | Playbook |
|---|---|---|---|---|---|
| `ssh-bruteforce` | Force brute SSH (Hydra / Medusa / Patator) | threshold | HIGH | T1110.001, T1021.004 | `bruteforce` |
| `password-spraying` | Password spraying (nombreux comptes depuis une IP) | threshold | HIGH | T1110.003 | `bruteforce` |
| `secforge-login-bruteforce` | Force brute sur la console SecForge | threshold | MEDIUM | T1110 | `bruteforce` |
| `web-login-bruteforce` | Force brute sur formulaire web (http-post-form) | threshold | HIGH | T1110.001 | `bruteforce` |
| `ssh-root-login` | Connexion SSH réussie en root | match | MEDIUM | T1078, T1021.004 | `account_compromise` |
| `port-scan` | Scan de ports (Nmap) détecté par le pare-feu | threshold | MEDIUM | T1046, T1595 | `port_scan` |
| `stealth-scan-flags` | Scan furtif XMAS / NULL / FIN | match | MEDIUM | T1046 | `port_scan` |
| `c2-beaconing` | Beaconing C2 (connexions périodiques) | beaconing | HIGH | T1071.001 | `c2_beaconing` |
| `registry-run-persistence` | Persistance suspecte via clé de registre Run | match | HIGH | T1547.001 | `persistence` |
| `scheduled-task-creation` | Création de tâche planifiée (schtasks /create) | match | MEDIUM | T1053.005 | `persistence` |
| `linux-cron-persistence` | Modification de crontab / service systemd par sudo | match | MEDIUM | T1053.005, T1543.003 | `persistence` |
| `office-spawns-shell` | Document Office lançant un interpréteur (dropper) | match | HIGH | T1204.002, T1566.001 | `malware` |
| `encoded-powershell` | PowerShell encodé (-EncodedCommand) | match | HIGH | T1027, T1059.001 | `malware` |
| `remote-thread-injection` | Injection de processus (CreateRemoteThread) | match | CRITICAL | T1055 | `malware` |
| `unix-reverse-shell` | Reverse shell Unix | match | CRITICAL | T1059.004 | `malware` |
| `shadow-file-access` | Lecture de /etc/shadow | match | HIGH | T1003.008 | `account_compromise` |
| `web-sqli-attempt` | Tentative d'injection SQL dans une URL | match | HIGH | T1190 | `web_attack` |
| `offensive-tool-user-agent` | Outil offensif identifié (User-Agent) | match | MEDIUM | T1595.002 | `web_attack` |
| `scan-secret-exposed` | Secret exposé dans un dépôt | match | CRITICAL | T1552.001 | `secret_leak` |
| `scan-critical-vulnerability` | Vulnérabilité critique dans la chaîne d'approvisionnement | match | HIGH | T1195.002, T1190 | `vulnerable_dependency` |

### Écrire une règle (N3)

```yaml
kind: threshold              # match | threshold | beaconing
selection:
  event.action: ssh_login
  event.outcome: failure
group_by: source.ip
threshold: 5                 # ou distinct_field + threshold pour du password spraying
window_seconds: 60
```

Modificateurs de champ : `champ|contains`, `|startswith`, `|endswith`, `|re`, `|cidr`, `|gte`, `|lte`, `|exists`,
`|all` ; conditions `and` / `or` / `not` entre sélections nommées. Le bouton **Tester** rejoue la règle sur
l'historique et affiche le nombre d'alertes qu'elle aurait générées : à faire avant toute activation pour
maîtriser le bruit.

## Playbooks

Chaque alerte et chaque incident portent un playbook (force brute, scan de ports, beaconing C2, persistance,
malware, attaque web, compromission de compte, fuite de secret, dépendance vulnérable, générique). Ses tâches
sont créées automatiquement par phase : *Identification → Confinement → Éradication → Rétablissement → Retour
d'expérience*.

## Indicateurs

- **Matrice de confusion** : VP / FP / bénins par règle, et les **faux négatifs** (incidents ouverts
  manuellement sans alerte), pour mesurer la précision de chaque règle et la réécrire si besoin.
- **MTTA / MTTR** : délai moyen de prise en charge et de résolution.
- **Couverture ATT&CK** : tactiques et techniques couvertes par les règles actives, et techniques réellement observées.
- **Veille** : croisement du catalogue CISA KEV avec les CVE trouvées par les scans, pour traiter en priorité les
  vulnérabilités activement exploitées.
