"""Secrets — Gitleaks (`--redact` : le secret n'est jamais stocké ni affiché)."""

from __future__ import annotations

from typing import ClassVar

from app.core.config import Settings
from app.engine.adapters.base import ParseError, ScannerAdapter, Target, load_json
from app.engine.normalize import NormalizedFinding
from app.engine.runner import ContainerSpec
from app.engine.workspace import Workspace
from app.models.finding import Category, Severity

# Clés cloud / jetons d'accès : criticité maximale ; clés génériques : HIGH.
_CRITICAL_RULES = (
    "aws",
    "gcp",
    "azure",
    "github",
    "gitlab",
    "private-key",
    "slack",
    "stripe",
    "openai",
    "anthropic",
    "jwt",
    "npm-access-token",
    "pypi",
)


class GitleaksAdapter(ScannerAdapter):
    name = "gitleaks"
    category = Category.secret
    ok_exit_codes: ClassVar[set[int]] = {0, 1}

    def build(self, ws: Workspace, settings: Settings, target: Target | None = None) -> ContainerSpec:
        return ContainerSpec(
            image=settings.image_gitleaks,
            tool=self.name,
            mounts=[ws.mount()],
            network="none",
            args=[
                "detect",
                "--source",
                ws.container_src,
                "--no-git",
                "--redact",
                "--no-banner",
                "--report-format",
                "json",
                "--report-path",
                "/dev/stdout",
                "--exit-code",
                "0",
                "--log-level",
                "error",
                "--max-target-megabytes",
                "5",
            ],
        )

    def parse(self, raw: str) -> list[NormalizedFinding]:
        data = load_json(raw)
        if data is None:
            return []
        if not isinstance(data, list):
            raise ParseError("gitleaks: unexpected format")
        out = []
        for i, leak in enumerate(data):
            rule = leak.get("RuleID", "secret")
            sev = Severity.CRITICAL if any(k in rule.lower() for k in _CRITICAL_RULES) else Severity.HIGH
            out.append(
                NormalizedFinding(
                    tool=self.name,
                    category=self.category,
                    severity=sev,
                    rule_id=rule,
                    title=f"Secret exposé : {rule}",
                    description=leak.get("Description", ""),
                    remediation="Révoquer et faire tourner le secret immédiatement, le retirer de l'historique Git "
                    "(git filter-repo) et le stocker dans un coffre (Vault, variables CI protégées).",
                    file_path=leak.get("File"),
                    line=leak.get("StartLine"),
                    cwe="CWE-798",
                    # Contexte = règle + ligne + colonne (jamais la valeur, même masquée)
                    context=f"{rule}:{leak.get('StartLine')}:{leak.get('StartColumn')}",
                    raw_index=i,
                )
            )
        return out
