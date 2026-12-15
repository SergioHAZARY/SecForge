"""IaC — Checkov (Terraform, Kubernetes, Dockerfile, CloudFormation, Helm...)."""

from __future__ import annotations

from typing import ClassVar

from app.core.config import Settings
from app.engine.adapters.base import ParseError, ScannerAdapter, Target, load_json, map_severity
from app.engine.normalize import NormalizedFinding
from app.engine.runner import ContainerSpec
from app.engine.workspace import Workspace
from app.models.finding import Category, Severity

# La version open source de Checkov ne fournit pas de sévérité : on l'estime par mots-clés du contrôle.
_HIGH_HINTS = (
    "privileged",
    "public",
    "0.0.0.0",
    "encrypt",
    "root",
    "admin",
    "secret",
    "password",
    "ssh",
    "rdp",
    "wildcard",
    "*",
    "iam",
    "host network",
    "hostpath",
    "capabilities",
)
_LOW_HINTS = ("healthcheck", "tag", "label", "description", "logging", "readiness", "liveness", "image pull")


def estimate_severity(name: str) -> Severity:
    lowered = name.lower()
    if any(h in lowered for h in _HIGH_HINTS):
        return Severity.HIGH
    if any(h in lowered for h in _LOW_HINTS):
        return Severity.LOW
    return Severity.MEDIUM


class CheckovAdapter(ScannerAdapter):
    name = "checkov"
    category = Category.iac
    ok_exit_codes: ClassVar[set[int]] = {0, 1}

    def build(self, ws: Workspace, settings: Settings, target: Target | None = None) -> ContainerSpec:
        return ContainerSpec(
            image=settings.image_checkov,
            tool=self.name,
            mounts=[ws.mount()],
            network="none",
            env={"HOME": "/tmp", "BC_SKIP_MAPPING": "TRUE", "CHECKOV_RUN_SCA_PACKAGE_SCAN_V2": "false"},
            args=[
                "-d",
                ws.container_src,
                "-o",
                "json",
                "--quiet",
                "--compact",
                "--soft-fail",
                "--skip-download",
                "--framework",
                "terraform",
                "kubernetes",
                "dockerfile",
                "cloudformation",
                "helm",
                "github_actions",
                "--skip-path",
                "node_modules",
            ],
        )

    def parse(self, raw: str) -> list[NormalizedFinding]:
        data = load_json(raw)
        if data is None:
            return []
        reports = data if isinstance(data, list) else [data]
        out: list[NormalizedFinding] = []
        idx = 0
        for report in reports:
            if not isinstance(report, dict):
                raise ParseError("checkov: unexpected format")
            if report.get("check_type") == "secrets":
                idx += len((report.get("results") or {}).get("failed_checks") or [])
                continue  # les secrets sont gérés par Gitleaks
            for c in (report.get("results") or {}).get("failed_checks") or []:
                name = c.get("check_name") or c.get("check_id", "")
                sev = map_severity(c["severity"]) if c.get("severity") else estimate_severity(name)
                line_range = c.get("file_line_range") or [None]
                out.append(
                    NormalizedFinding(
                        tool=self.name,
                        category=self.category,
                        severity=sev,
                        rule_id=c.get("check_id", "CKV"),
                        title=name,
                        description=f"Ressource : {c.get('resource', '')}",
                        remediation=c.get("guideline") or "",
                        file_path=c.get("file_path"),
                        line=line_range[0],
                        references=[c["guideline"]] if c.get("guideline") else [],
                        context=f"{c.get('resource', '')}",
                        raw_index=idx,
                    )
                )
                idx += 1
        return out
