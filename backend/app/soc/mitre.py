"""Sous-ensemble du référentiel MITRE ATT&CK (Enterprise) utilisé par les règles SecForge."""

from __future__ import annotations

TACTICS: dict[str, str] = {
    "TA0043": "Reconnaissance",
    "TA0001": "Initial Access",
    "TA0002": "Execution",
    "TA0003": "Persistence",
    "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion",
    "TA0006": "Credential Access",
    "TA0007": "Discovery",
    "TA0008": "Lateral Movement",
    "TA0009": "Collection",
    "TA0011": "Command and Control",
    "TA0010": "Exfiltration",
    "TA0040": "Impact",
}

# technique -> (nom, tactique principale)
TECHNIQUES: dict[str, tuple[str, str]] = {
    "T1595": ("Active Scanning", "TA0043"),
    "T1595.002": ("Vulnerability Scanning", "TA0043"),
    "T1190": ("Exploit Public-Facing Application", "TA0001"),
    "T1566.001": ("Phishing: Spearphishing Attachment", "TA0001"),
    "T1195.002": ("Supply Chain Compromise: Software Supply Chain", "TA0001"),
    "T1078": ("Valid Accounts", "TA0001"),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", "TA0002"),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell", "TA0002"),
    "T1204.002": ("User Execution: Malicious File", "TA0002"),
    "T1053.005": ("Scheduled Task/Job: Scheduled Task", "TA0003"),
    "T1547.001": ("Boot or Logon Autostart: Registry Run Keys / Startup Folder", "TA0003"),
    "T1543.003": ("Create or Modify System Process: Windows Service", "TA0003"),
    "T1546.003": ("Event Triggered Execution: WMI Event Subscription", "TA0003"),
    "T1574.001": ("Hijack Execution Flow: DLL Search Order Hijacking", "TA0003"),
    "T1027": ("Obfuscated Files or Information", "TA0005"),
    "T1055": ("Process Injection", "TA0005"),
    "T1110": ("Brute Force", "TA0006"),
    "T1110.001": ("Brute Force: Password Guessing", "TA0006"),
    "T1110.003": ("Brute Force: Password Spraying", "TA0006"),
    "T1552.001": ("Unsecured Credentials: Credentials In Files", "TA0006"),
    "T1003.008": ("OS Credential Dumping: /etc/passwd and /etc/shadow", "TA0006"),
    "T1046": ("Network Service Discovery", "TA0007"),
    "T1021.004": ("Remote Services: SSH", "TA0008"),
    "T1071.001": ("Application Layer Protocol: Web Protocols", "TA0011"),
    "T1041": ("Exfiltration Over C2 Channel", "TA0010"),
    "T1486": ("Data Encrypted for Impact", "TA0040"),
}


def technique_name(tid: str) -> str:
    return TECHNIQUES.get(tid, (tid, ""))[0]


def coverage(rule_techniques: list[list[str]], alert_techniques: dict[str, int]) -> list[dict[str, object]]:
    """Matrice de couverture : pour chaque tactique, techniques couvertes par des règles et alertes observées."""
    covered: dict[str, int] = {}
    for rule_techs in rule_techniques:
        for t in rule_techs:
            covered[t] = covered.get(t, 0) + 1
    matrix: list[dict[str, object]] = []
    for ta_id, ta_name in TACTICS.items():
        techs: list[dict[str, str | int]] = [
            {"id": t, "name": name, "rules": covered.get(t, 0), "alerts": alert_techniques.get(t, 0)}
            for t, (name, tactic) in TECHNIQUES.items()
            if tactic == ta_id
        ]
        matrix.append(
            {"id": ta_id, "name": ta_name, "techniques": techs, "covered": sum(1 for t in techs if int(t["rules"]) > 0)}
        )
    return matrix
