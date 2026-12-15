"""Modèle de finding normalisé, empreinte stable et déduplication."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path

from app.engine.owasp import normalize_cwe, owasp_for
from app.models.finding import SEVERITY_ORDER, Category, Severity

_WS_RE = re.compile(r"\s+")


@dataclass
class NormalizedFinding:
    tool: str
    category: Category
    severity: Severity
    rule_id: str
    title: str
    description: str = ""
    remediation: str = ""
    file_path: str | None = None
    line: int | None = None
    cwe: str | None = None
    owasp_top10_2021: str | None = None
    package: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    references: list[str] = field(default_factory=list)
    aliases: list[str] = field(default_factory=list)  # CVE/GHSA/PYSEC équivalents
    owasp_labels: list[str] = field(default_factory=list)
    context: str | None = None  # contenu de la ligne de code (hors secrets) pour l'empreinte
    raw_index: int | None = None
    job: str = ""  # job d'orchestration source (outil + cible) => artefact brut
    tools: list[str] = field(default_factory=list)
    fingerprint: str = ""

    def finalize(self) -> NormalizedFinding:
        self.cwe = normalize_cwe(self.cwe)
        self.owasp_top10_2021 = self.owasp_top10_2021 or owasp_for(self.category.value, self.cwe, self.owasp_labels)
        self.file_path = normalize_path(self.file_path)
        self.title = (self.title or self.rule_id)[:500]
        if not self.tools:
            self.tools = [self.tool]
        self.fingerprint = compute_fingerprint(self)
        return self

    @property
    def vuln_key(self) -> str:
        """Identifiant canonique d'une vulnérabilité : CVE si connu, sinon l'identifiant de l'outil."""
        ids = [self.rule_id, *self.aliases]
        cves = sorted(i.upper() for i in ids if i and i.upper().startswith("CVE-"))
        if cves:
            return cves[0]
        ghsa = sorted(i for i in ids if i and i.upper().startswith("GHSA-"))
        return ghsa[0] if ghsa else self.rule_id


def normalize_path(path: str | None) -> str | None:
    if not path:
        return None
    p = path.replace("\\", "/")
    for prefix in ("/workspaces/", "/src/"):
        if p.startswith(prefix):
            parts = p.split("/")
            # /workspaces/<scan>/src/<chemin> -> <chemin>
            p = "/".join(parts[4:]) if prefix == "/workspaces/" and len(parts) > 4 else "/".join(parts[2:])
    return p.removeprefix("./").lstrip("/") or None


def _norm_text(value: str | None) -> str:
    return _WS_RE.sub(" ", (value or "").strip().lower())


def compute_fingerprint(f: NormalizedFinding) -> str:
    """Empreinte stable, indépendante de l'outil et des numéros de ligne quand c'est possible.

    - dépendances / image : (catégorie, vulnérabilité canonique, paquet, version) => fusion trivy + pip-audit/npm ;
    - code / IaC / secrets : (catégorie, règle, fichier, contexte normalisé de la ligne) ; à défaut la ligne.
    """
    if f.category in (Category.dependency, Category.image):
        key = [f.category.value, f.vuln_key, (f.package or "").lower(), f.installed_version or ""]
        if f.category == Category.image:
            key.append(f.file_path or "")  # cible (image) analysée
    else:
        anchor = _norm_text(f.context) if f.context else str(f.line or "")
        key = [f.category.value, f.rule_id.lower(), f.file_path or "", anchor]
    return hashlib.sha256("\x1f".join(key).encode()).hexdigest()


def read_context(src_root: Path, f: NormalizedFinding) -> str | None:
    """Lit la ligne visée pour stabiliser l'empreinte (jamais pour les secrets : on ne lit pas de secret)."""
    if f.category == Category.secret or not f.file_path or not f.line:
        return None
    try:
        path = (src_root / f.file_path).resolve()
        if not path.is_relative_to(src_root.resolve()) or not path.is_file() or path.stat().st_size > 5_000_000:
            return None
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for i, text in enumerate(fh, start=1):
                if i == f.line:
                    return text.strip()[:500]
    except OSError:
        return None
    return None


def deduplicate(findings: list[NormalizedFinding]) -> list[NormalizedFinding]:
    """Fusionne les findings de même empreinte (ex. même CVE vue par Trivy et pip-audit).

    On conserve la sévérité la plus haute, la version corrigée la plus précise et l'union des outils.
    """
    merged: dict[str, NormalizedFinding] = {}
    for f in findings:
        if not f.fingerprint:
            f.finalize()
        cur = merged.get(f.fingerprint)
        if cur is None:
            merged[f.fingerprint] = f
            continue
        cur.tools = sorted(set(cur.tools) | set(f.tools))
        if SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[cur.severity]:
            cur.severity = f.severity
        cur.fixed_version = cur.fixed_version or f.fixed_version
        cur.cwe = cur.cwe or f.cwe
        cur.description = cur.description or f.description
        cur.references = list(dict.fromkeys([*cur.references, *f.references]))[:20]
        cur.aliases = list(dict.fromkeys([*cur.aliases, *f.aliases]))
    return list(merged.values())
