"""Règles de détection fournies avec SecForge.

Elles traduisent en cas d'usage SOC les compétences défensives des supports de formation :
IDS/IPS (signatures + anomalies), force brute Hydra/Medusa/Patator (auth.log, access.log),
scanning Nmap (pare-feu, scans XMAS/NULL), persistance (MITRE TA0003, règle Sigma clé Run),
dropper/loader (Office -> shell, PowerShell encodé, injection), beaconing C2.
"""

from __future__ import annotations

from typing import Any

SHELLS = ["\\cmd.exe", "\\powershell.exe", "\\pwsh.exe", "\\wscript.exe", "\\cscript.exe", "\\mshta.exe"]

BUILTIN_RULES: list[dict[str, Any]] = [
    {
        "slug": "ssh-bruteforce",
        "kind": "threshold",
        "level": "high",
        "logsource": "authentication",
        "name": "Force brute SSH (Hydra / Medusa / Patator)",
        "description": "Au moins 5 échecs d'authentification SSH depuis la même IP en 60 s (auth.log). "
        "Contre-mesures : fail2ban, désactiver l'authentification par mot de passe, MFA.",
        "mitre_tactic": "TA0006",
        "mitre_techniques": ["T1110.001", "T1021.004"],
        "playbook": "bruteforce",
        "definition": {
            "selection": {"category": "authentication", "outcome": "failure", "fields.service": "ssh"},
            "group_by": ["src_ip"],
            "threshold": 5,
            "window_seconds": 60,
        },
    },
    {
        "slug": "password-spraying",
        "kind": "threshold",
        "level": "high",
        "logsource": "authentication",
        "name": "Password spraying (nombreux comptes depuis une IP)",
        "description": "Échecs d'authentification sur au moins 5 comptes distincts depuis la même IP en 10 min.",
        "mitre_tactic": "TA0006",
        "mitre_techniques": ["T1110.003"],
        "playbook": "bruteforce",
        "definition": {
            "selection": {"category": "authentication", "outcome": "failure"},
            "group_by": ["src_ip"],
            "threshold": 5,
            "window_seconds": 600,
            "distinct": "user",
        },
    },
    {
        "slug": "secforge-login-bruteforce",
        "kind": "threshold",
        "level": "medium",
        "logsource": "authentication",
        "name": "Force brute sur la console SecForge",
        "description": "SecForge se surveille lui-même : 8 échecs de connexion à l'API en 5 min depuis une IP.",
        "mitre_tactic": "TA0006",
        "mitre_techniques": ["T1110"],
        "playbook": "bruteforce",
        "definition": {
            "selection": {"source": "secforge", "outcome": "failure"},
            "group_by": ["src_ip"],
            "threshold": 8,
            "window_seconds": 300,
        },
    },
    {
        "slug": "web-login-bruteforce",
        "kind": "threshold",
        "level": "high",
        "logsource": "web",
        "name": "Force brute sur formulaire web (http-post-form)",
        "description": "Au moins 20 POST sur une page de connexion depuis la même IP en 60 s (access.log).",
        "mitre_tactic": "TA0006",
        "mitre_techniques": ["T1110.001"],
        "playbook": "bruteforce",
        "definition": {
            "selection": {
                "category": "web",
                "fields.method": "POST",
                "fields.url|re": "(login|signin|auth|wp-login|session)",
            },
            "group_by": ["src_ip"],
            "threshold": 20,
            "window_seconds": 60,
        },
    },
    {
        "slug": "ssh-root-login",
        "kind": "match",
        "level": "medium",
        "logsource": "authentication",
        "name": "Connexion SSH réussie en root",
        "description": "Connexion directe en root : à interdire (PermitRootLogin no) et à vérifier.",
        "mitre_tactic": "TA0001",
        "mitre_techniques": ["T1078", "T1021.004"],
        "playbook": "account_compromise",
        "definition": {
            "selection": {"category": "authentication", "outcome": "success", "user": "root", "fields.service": "ssh"}
        },
    },
    {
        "slug": "port-scan",
        "kind": "threshold",
        "level": "medium",
        "logsource": "network",
        "name": "Scan de ports (Nmap) détecté par le pare-feu",
        "description": "Une IP a sondé au moins 15 ports distincts en 60 s.",
        "mitre_tactic": "TA0007",
        "mitre_techniques": ["T1046", "T1595"],
        "playbook": "port_scan",
        "definition": {
            "selection": {"category": "network", "fields.dst_port|exists": True},
            "group_by": ["src_ip"],
            "threshold": 15,
            "window_seconds": 60,
            "distinct": "fields.dst_port",
        },
    },
    {
        "slug": "stealth-scan-flags",
        "kind": "match",
        "level": "medium",
        "logsource": "network",
        "name": "Scan furtif XMAS / NULL / FIN",
        "description": "Combinaisons de flags TCP anormales (cf. règles iptables anti-XMAS/NULL).",
        "mitre_tactic": "TA0007",
        "mitre_techniques": ["T1046"],
        "playbook": "port_scan",
        "definition": {
            "xmas": {"category": "network", "fields.flags|contains|all": ["FIN", "PSH", "URG"]},
            "null": {"category": "network", "fields.protocol": "TCP", "fields.flags": ""},
            "condition": "xmas or null",
        },
    },
    {
        "slug": "c2-beaconing",
        "kind": "beaconing",
        "level": "high",
        "logsource": "network",
        "name": "Beaconing C2 (connexions périodiques)",
        "description": "Connexions sortantes à intervalle régulier (écart-type faible) vers la même destination : "
        "agent RAT/botnet probable.",
        "mitre_tactic": "TA0011",
        "mitre_techniques": ["T1071.001"],
        "playbook": "c2_beaconing",
        "definition": {
            "selection": {"category": "network", "fields.dst_ip|exists": True},
            "group_by": ["src_ip", "fields.dst_ip"],
            "min_events": 6,
            "max_jitter_ratio": 0.1,
            "min_interval_seconds": 10,
        },
    },
    {
        "slug": "registry-run-persistence",
        "kind": "match",
        "level": "high",
        "logsource": "registry",
        "name": "Persistance suspecte via clé de registre Run",
        "description": "Création d'une valeur sous ...\\CurrentVersion\\Run par un interpréteur (règle Sigma).",
        "mitre_tactic": "TA0003",
        "mitre_techniques": ["T1547.001"],
        "playbook": "persistence",
        "definition": {
            "selection": {
                "category": "registry",
                "fields.TargetObject|contains": "\\Run\\",
                "fields.Image|endswith": ["\\powershell.exe", "\\cmd.exe", "\\wscript.exe"],
            }
        },
    },
    {
        "slug": "scheduled-task-creation",
        "kind": "match",
        "level": "medium",
        "logsource": "process",
        "name": "Création de tâche planifiée (schtasks /create)",
        "description": "Mécanisme de persistance fréquent (T1053.005).",
        "mitre_tactic": "TA0003",
        "mitre_techniques": ["T1053.005"],
        "playbook": "persistence",
        "definition": {
            "selection": {"category": "process", "fields.CommandLine|contains|all": ["schtasks", "/create"]}
        },
    },
    {
        "slug": "linux-cron-persistence",
        "kind": "match",
        "level": "medium",
        "logsource": "process",
        "name": "Modification de crontab / service systemd par sudo",
        "description": "Persistance Linux : ajout de tâche cron ou d'unité systemd.",
        "mitre_tactic": "TA0003",
        "mitre_techniques": ["T1053.005", "T1543.003"],
        "playbook": "persistence",
        "definition": {
            "selection": {
                "category": "process",
                "fields.CommandLine|re": r"(crontab\s+-e|/etc/cron|systemctl\s+enable|"
                r"/etc/systemd/system/)",
            }
        },
    },
    {
        "slug": "office-spawns-shell",
        "kind": "match",
        "level": "high",
        "logsource": "process",
        "name": "Document Office lançant un interpréteur (dropper)",
        "description": "WINWORD/EXCEL/OUTLOOK parent de cmd/powershell : macro malveillante probable.",
        "mitre_tactic": "TA0002",
        "mitre_techniques": ["T1204.002", "T1566.001"],
        "playbook": "malware",
        "definition": {
            "selection": {
                "category": "process",
                "fields.ParentImage|endswith": ["\\winword.exe", "\\excel.exe", "\\outlook.exe", "\\powerpnt.exe"],
                "fields.Image|endswith": SHELLS,
            }
        },
    },
    {
        "slug": "encoded-powershell",
        "kind": "match",
        "level": "high",
        "logsource": "process",
        "name": "PowerShell encodé (-EncodedCommand)",
        "description": "Obfuscation typique d'un loader fileless.",
        "mitre_tactic": "TA0005",
        "mitre_techniques": ["T1027", "T1059.001"],
        "playbook": "malware",
        "definition": {
            "selection": {
                "category": "process",
                "fields.CommandLine|re": r"(?:^|\s)-(?:e|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{20}",
            }
        },
    },
    {
        "slug": "remote-thread-injection",
        "kind": "match",
        "level": "critical",
        "logsource": "process",
        "name": "Injection de processus (CreateRemoteThread)",
        "description": "Sysmon Event ID 8 : thread distant créé dans un autre processus (process injection).",
        "mitre_tactic": "TA0005",
        "mitre_techniques": ["T1055"],
        "playbook": "malware",
        "definition": {
            "selection": {"source": "sysmon", "fields.EventID": 8},
            "filter": {"fields.SourceImage|endswith": ["\\csrss.exe", "\\wininit.exe"]},
            "condition": "selection and not filter",
        },
    },
    {
        "slug": "unix-reverse-shell",
        "kind": "match",
        "level": "critical",
        "logsource": "process",
        "name": "Reverse shell Unix",
        "description": "Ligne de commande typique d'un reverse shell (/dev/tcp, nc -e, bash -i).",
        "mitre_tactic": "TA0002",
        "mitre_techniques": ["T1059.004"],
        "playbook": "malware",
        "definition": {"selection": {"fields.CommandLine|re": r"(/dev/tcp/|\bnc(at)?\b.*\s-e\s|bash\s+-i\s+>&)"}},
    },
    {
        "slug": "shadow-file-access",
        "kind": "match",
        "level": "high",
        "logsource": "process",
        "name": "Lecture de /etc/shadow",
        "description": "Accès aux empreintes de mots de passe (préparation de cassage hors-ligne).",
        "mitre_tactic": "TA0006",
        "mitre_techniques": ["T1003.008"],
        "playbook": "account_compromise",
        "definition": {"selection": {"fields.CommandLine|re": r"\b(cat|less|more|cp|tail|head)\b.*/etc/shadow"}},
    },
    {
        "slug": "web-sqli-attempt",
        "kind": "match",
        "level": "high",
        "logsource": "web",
        "name": "Tentative d'injection SQL dans une URL",
        "description": "Motifs d'injection SQL classiques dans la requête HTTP.",
        "mitre_tactic": "TA0001",
        "mitre_techniques": ["T1190"],
        "playbook": "web_attack",
        "definition": {
            "selection": {
                "category": "web",
                "fields.url|re": r"(union(%20|\+|\s)+select|%27(%20|\+)or(%20|\+)1=1|"
                r"'\s*or\s*'?1'?\s*=\s*'?1|sleep\(\d+\)|information_schema)",
            }
        },
    },
    {
        "slug": "offensive-tool-user-agent",
        "kind": "match",
        "level": "medium",
        "logsource": "web",
        "name": "Outil offensif identifié (User-Agent)",
        "description": "Nikto, sqlmap, Nmap NSE, Hydra, WPScan, Nuclei... dans l'en-tête User-Agent.",
        "mitre_tactic": "TA0043",
        "mitre_techniques": ["T1595.002"],
        "playbook": "web_attack",
        "definition": {
            "selection": {
                "category": "web",
                "fields.user_agent|re": r"(nikto|sqlmap|nmap|hydra|wpscan|nuclei|masscan|"
                r"dirbuster|gobuster|medusa|patator)",
            }
        },
    },
    # Règles alimentées par les scans de dépôts (le scanner SecForge devient une source du SOC).
    {
        "slug": "scan-secret-exposed",
        "kind": "match",
        "level": "critical",
        "logsource": "secforge-scan",
        "name": "Secret exposé dans un dépôt",
        "description": "Gitleaks a détecté un identifiant dans le code : à révoquer immédiatement.",
        "mitre_tactic": "TA0006",
        "mitre_techniques": ["T1552.001"],
        "playbook": "secret_leak",
        "definition": {"selection": {"source": "secforge-scan", "fields.category": "secret"}},
    },
    {
        "slug": "scan-critical-vulnerability",
        "kind": "match",
        "level": "high",
        "logsource": "secforge-scan",
        "name": "Vulnérabilité critique dans la chaîne d'approvisionnement",
        "description": "Dépendance ou image de base avec une vulnérabilité CRITICAL.",
        "mitre_tactic": "TA0001",
        "mitre_techniques": ["T1195.002", "T1190"],
        "playbook": "vulnerable_dependency",
        "definition": {
            "selection": {
                "source": "secforge-scan",
                "fields.category": ["dependency", "image"],
                "fields.severity": "CRITICAL",
            }
        },
    },
]
