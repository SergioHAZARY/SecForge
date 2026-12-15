"""Playbooks de réponse (procédures d'urgence) alignés sur le cycle NIST SP 800-61.

Chaque playbook fournit, par phase, les actions recommandées en FR et EN. À l'ouverture d'un
incident, elles deviennent des tâches à cocher (traçabilité des actions de N2/N3).
"""

from __future__ import annotations

from typing import Any, TypedDict

from app.models.soc import Phase

Step = tuple[Phase, str, str]  # (phase, FR, EN)


class Playbook(TypedDict):
    title: dict[str, str]
    steps: list[Step]


PLAYBOOKS: dict[str, Playbook] = {
    "bruteforce": {
        "title": {"fr": "Attaque par force brute", "en": "Brute-force attack"},
        "steps": [
            (
                Phase.identification,
                "Confirmer la source (IP, pays, ASN) et le volume d'échecs dans auth.log / access.log",
                "Confirm the source (IP, country, ASN) and failure volume in auth.log / access.log",
            ),
            (
                Phase.identification,
                "Vérifier si une connexion a RÉUSSI après les échecs (compte compromis ?)",
                "Check whether a login SUCCEEDED after the failures (compromised account?)",
            ),
            (
                Phase.containment,
                "Bannir l'IP (fail2ban / pare-feu / WAF) et activer le rate-limiting",
                "Ban the IP (fail2ban / firewall / WAF) and enable rate limiting",
            ),
            (
                Phase.eradication,
                "Réinitialiser les mots de passe des comptes ciblés, verrouiller les comptes par défaut",
                "Reset targeted accounts' passwords, lock default accounts",
            ),
            (
                Phase.recovery,
                "Désactiver PasswordAuthentication SSH, imposer clés + MFA, remplacer FTP par SFTP",
                "Disable SSH PasswordAuthentication, enforce keys + MFA, replace FTP with SFTP",
            ),
            (
                Phase.lessons_learned,
                "Ajuster le seuil de la règle si faux positifs, documenter l'IoC (MISP)",
                "Tune the rule threshold if false positives, record the IoC (MISP)",
            ),
        ],
    },
    "port_scan": {
        "title": {"fr": "Reconnaissance / scan réseau", "en": "Reconnaissance / network scan"},
        "steps": [
            (
                Phase.identification,
                "Identifier l'IP source, les ports visés et le type de scan (SYN, XMAS, NULL)",
                "Identify the source IP, targeted ports and scan type (SYN, XMAS, NULL)",
            ),
            (
                Phase.containment,
                "Bloquer l'IP en entrée, vérifier qu'aucun service inutile n'est exposé",
                "Block the IP inbound, check no unnecessary service is exposed",
            ),
            (
                Phase.eradication,
                "Fermer les ports non nécessaires (politique DROP par défaut)",
                "Close unnecessary ports (default DROP policy)",
            ),
            (
                Phase.recovery,
                "Surveiller les tentatives d'exploitation consécutives (24-72 h)",
                "Monitor follow-up exploitation attempts (24-72 h)",
            ),
            (
                Phase.lessons_learned,
                "Envisager un honeypot et la mise à jour des signatures IDS",
                "Consider a honeypot and IDS signature updates",
            ),
        ],
    },
    "c2_beaconing": {
        "title": {"fr": "Canal de commande et contrôle (C2)", "en": "Command and control channel (C2)"},
        "steps": [
            (
                Phase.identification,
                "Identifier le processus à l'origine des connexions (EDR, netstat, Sysmon EID 3)",
                "Identify the process making the connections (EDR, netstat, Sysmon EID 3)",
            ),
            (
                Phase.containment,
                "Isoler la machine du réseau, bloquer l'IP/domaine C2 (proxy, DNS, pare-feu)",
                "Isolate the host, block the C2 IP/domain (proxy, DNS, firewall)",
            ),
            (
                Phase.eradication,
                "Analyser la mémoire (Volatility), supprimer l'agent et ses persistances",
                "Analyse memory (Volatility), remove the agent and its persistence",
            ),
            (
                Phase.recovery,
                "Réinstaller depuis une source saine, faire tourner les identifiants exposés",
                "Rebuild from a clean source, rotate exposed credentials",
            ),
            (
                Phase.lessons_learned,
                "Chasser le même IoC sur tout le parc (threat hunting N3)",
                "Hunt for the same IoC fleet-wide (L3 threat hunting)",
            ),
        ],
    },
    "persistence": {
        "title": {"fr": "Mécanisme de persistance", "en": "Persistence mechanism"},
        "steps": [
            (
                Phase.identification,
                "Lister les autostarts (Autoruns, clés Run/RunOnce, tâches, services, cron)",
                "List autostarts (Autoruns, Run/RunOnce keys, tasks, services, cron)",
            ),
            (
                Phase.containment,
                "Isoler la machine, désactiver la tâche/clé malveillante",
                "Isolate the host, disable the malicious task/key",
            ),
            (
                Phase.eradication,
                "Supprimer la persistance et le binaire associé, vérifier les DLL chargées",
                "Remove the persistence and related binary, check loaded DLLs",
            ),
            (
                Phase.recovery,
                "Comparer avec la baseline des services légitimes, surveiller la réapparition",
                "Compare with the legitimate services baseline, watch for reappearance",
            ),
            (
                Phase.lessons_learned,
                "Activer la journalisation WMI (EID 19-21) et Sysmon EID 12-14",
                "Enable WMI logging (EID 19-21) and Sysmon EID 12-14",
            ),
        ],
    },
    "malware": {
        "title": {"fr": "Exécution malveillante (dropper / loader)", "en": "Malicious execution (dropper / loader)"},
        "steps": [
            (
                Phase.identification,
                "Reconstituer l'arbre de processus (Sysmon EID 1, 8, 10, 11) et l'origine",
                "Rebuild the process tree (Sysmon EID 1, 8, 10, 11) and the origin",
            ),
            (
                Phase.containment,
                "Isoler l'hôte via l'EDR, bloquer le hash et les domaines associés",
                "Isolate the host via EDR, block the hash and related domains",
            ),
            (
                Phase.eradication,
                "Analyse en sandbox isolée (pas d'exécution manuelle), retrait des artefacts",
                "Analyse in an isolated sandbox (no manual execution), remove artefacts",
            ),
            (
                Phase.recovery,
                "Désactiver les macros par défaut, restaurer depuis sauvegarde saine",
                "Disable macros by default, restore from a clean backup",
            ),
            (
                Phase.lessons_learned,
                "Créer/affiner une règle Sigma pour chaque étape détectée",
                "Create/tune a Sigma rule for each detected stage",
            ),
        ],
    },
    "web_attack": {
        "title": {"fr": "Attaque applicative web", "en": "Web application attack"},
        "steps": [
            (
                Phase.identification,
                "Corréler requêtes et réponses (codes 200/500) : l'attaque a-t-elle réussi ?",
                "Correlate requests and responses (200/500): did the attack succeed?",
            ),
            (
                Phase.containment,
                "Bloquer l'IP au WAF, activer une règle virtuelle (virtual patching)",
                "Block the IP at the WAF, enable a virtual patching rule",
            ),
            (
                Phase.eradication,
                "Corriger le code (requêtes paramétrées, encodage de sortie) — voir findings SAST",
                "Fix the code (parameterised queries, output encoding) — see SAST findings",
            ),
            (
                Phase.recovery,
                "Vérifier l'intégrité des données, relancer un scan SecForge",
                "Verify data integrity, re-run a SecForge scan",
            ),
            (
                Phase.lessons_learned,
                "Ajouter un test de non-régression et un scan DAST (OWASP ZAP)",
                "Add a regression test and a DAST scan (OWASP ZAP)",
            ),
        ],
    },
    "account_compromise": {
        "title": {"fr": "Compte à privilèges exposé", "en": "Privileged account exposure"},
        "steps": [
            (
                Phase.identification,
                "Valider l'activité avec le propriétaire du compte",
                "Validate the activity with the account owner",
            ),
            (
                Phase.containment,
                "Révoquer les sessions et clés SSH, réinitialiser le mot de passe",
                "Revoke sessions and SSH keys, reset the password",
            ),
            (
                Phase.eradication,
                "Interdire PermitRootLogin, appliquer le moindre privilège (sudoers)",
                "Disallow PermitRootLogin, apply least privilege (sudoers)",
            ),
            (
                Phase.recovery,
                "Surveiller renforcée du compte pendant 7 jours",
                "Enhanced monitoring of the account for 7 days",
            ),
            (Phase.lessons_learned, "Revue des droits et des comptes partagés", "Review rights and shared accounts"),
        ],
    },
    "secret_leak": {
        "title": {"fr": "Fuite de secret dans le code", "en": "Secret leaked in code"},
        "steps": [
            (
                Phase.identification,
                "Identifier le fournisseur et la portée du secret (lecture/écriture, prod ?)",
                "Identify the provider and scope of the secret (read/write, prod?)",
            ),
            (
                Phase.containment,
                "RÉVOQUER le secret immédiatement chez le fournisseur",
                "REVOKE the secret at the provider immediately",
            ),
            (
                Phase.eradication,
                "Purger l'historique Git (git filter-repo), forcer la rotation",
                "Purge Git history (git filter-repo), enforce rotation",
            ),
            (
                Phase.recovery,
                "Stocker le secret dans un coffre (Vault) ou variables CI protégées",
                "Store the secret in a vault (Vault) or protected CI variables",
            ),
            (
                Phase.lessons_learned,
                "Ajouter Gitleaks en pre-commit et en CI bloquante",
                "Add Gitleaks as pre-commit hook and blocking CI step",
            ),
        ],
    },
    "vulnerable_dependency": {
        "title": {"fr": "Composant vulnérable", "en": "Vulnerable component"},
        "steps": [
            (
                Phase.identification,
                "Vérifier l'exploitabilité (catalogue CISA KEV, exposition Internet)",
                "Check exploitability (CISA KEV catalogue, internet exposure)",
            ),
            (
                Phase.containment,
                "Atténuer (WAF, désactivation de la fonctionnalité) si pas de correctif",
                "Mitigate (WAF, disable the feature) if no fix is available",
            ),
            (
                Phase.eradication,
                "Mettre à jour vers la version corrigée, régénérer le lockfile",
                "Upgrade to the fixed version, regenerate the lockfile",
            ),
            (
                Phase.recovery,
                "Reconstruire et redéployer l'image signée, relancer le scan",
                "Rebuild and redeploy the signed image, re-run the scan",
            ),
            (
                Phase.lessons_learned,
                "Activer Renovate/Dependabot et un SLA de correction par sévérité",
                "Enable Renovate/Dependabot and a fix SLA per severity",
            ),
        ],
    },
    "generic": {
        "title": {"fr": "Incident de sécurité", "en": "Security incident"},
        "steps": [
            (
                Phase.identification,
                "Qualifier l'incident (périmètre, impact, sévérité)",
                "Qualify the incident (scope, impact, severity)",
            ),
            (Phase.containment, "Contenir la menace", "Contain the threat"),
            (Phase.eradication, "Supprimer la cause racine", "Remove the root cause"),
            (Phase.recovery, "Restaurer le service", "Restore service"),
            (Phase.lessons_learned, "Retour d'expérience et amélioration des règles", "Post-mortem and rule tuning"),
        ],
    },
}


def playbook_steps(name: str) -> list[Step]:
    pb = PLAYBOOKS.get(name) or PLAYBOOKS["generic"]
    return list(pb["steps"])


def render_playbook(name: str, lang: str) -> dict[str, Any]:
    pb = PLAYBOOKS.get(name) or PLAYBOOKS["generic"]
    return {
        "name": name if name in PLAYBOOKS else "generic",
        "title": pb["title"].get(lang, pb["title"]["en"]),
        "steps": [{"phase": ph.value, "action": fr if lang == "fr" else en} for ph, fr, en in pb["steps"]],
    }
