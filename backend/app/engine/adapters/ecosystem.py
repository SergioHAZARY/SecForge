"""SCA par écosystème : pip-audit (Python) et npm audit (Node.js)."""

from __future__ import annotations

from typing import ClassVar

from app.core.config import Settings
from app.engine.adapters.base import ParseError, ScannerAdapter, Target, load_json, map_severity
from app.engine.normalize import NormalizedFinding
from app.engine.runner import ContainerSpec
from app.engine.workspace import Workspace
from app.models.finding import Category, Severity


class PipAuditAdapter(ScannerAdapter):
    """pip-audit en mode `--no-deps --disable-pip` : aucun paquet du dépôt n'est installé ni exécuté."""

    name = "pip-audit"
    category = Category.dependency
    ok_exit_codes: ClassVar[set[int]] = {0, 1}

    def build(self, ws: Workspace, settings: Settings, target: Target | None = None) -> ContainerSpec:
        if target is None:
            raise ValueError("pip-audit requires a requirements file")
        return ContainerSpec(
            image=settings.image_pip_audit,
            tool=self.name,
            mounts=[ws.mount()],
            env={"HOME": "/tmp", "PIP_NO_INPUT": "1"},
            args=[
                "-r",
                target.path,
                "--no-deps",
                "--disable-pip",
                "-f",
                "json",
                "--progress-spinner",
                "off",
                "--desc",
                "on",
                "--aliases",
                "on",
            ],
        )

    def parse(self, raw: str) -> list[NormalizedFinding]:
        data = load_json(raw)
        if data is None:
            return []
        if not isinstance(data, dict) or "dependencies" not in data:
            raise ParseError("pip-audit: unexpected format")
        out = []
        idx = 0
        for dep in data["dependencies"]:
            for v in dep.get("vulns") or []:
                aliases = list(v.get("aliases") or [])
                fixes = v.get("fix_versions") or []
                # pip-audit ne publie pas de sévérité : HIGH par défaut pour une vulnérabilité avec CVE.
                sev = Severity.HIGH if any(a.startswith("CVE-") for a in aliases) else Severity.MEDIUM
                out.append(
                    NormalizedFinding(
                        tool=self.name,
                        category=self.category,
                        severity=sev,
                        rule_id=v.get("id", ""),
                        title=f"{v.get('id')} in {dep.get('name')} {dep.get('version')}",
                        description=(v.get("description") or "")[:4000],
                        remediation=f"Mettre à jour {dep.get('name')} vers {fixes[0]}." if fixes else "",
                        file_path="requirements.txt",
                        package=dep.get("name"),
                        installed_version=dep.get("version"),
                        fixed_version=", ".join(fixes) or None,
                        aliases=[v.get("id", ""), *aliases],
                        raw_index=idx,
                    )
                )
                idx += 1
        return out


class NpmAuditAdapter(ScannerAdapter):
    """`npm audit --package-lock-only` : lit le lockfile, n'installe rien et n'exécute aucun script."""

    name = "npm-audit"
    category = Category.dependency
    ok_exit_codes: ClassVar[set[int]] = {0, 1}

    def build(self, ws: Workspace, settings: Settings, target: Target | None = None) -> ContainerSpec:
        if target is None:
            raise ValueError("npm-audit requires a lockfile directory")
        return ContainerSpec(
            image=settings.image_npm,
            tool=self.name,
            mounts=[ws.mount()],
            workdir=target.path,
            env={
                "HOME": "/tmp",
                "npm_config_cache": "/tmp/npm",
                "npm_config_update_notifier": "false",
                "npm_config_fund": "false",
                "npm_config_ignore_scripts": "true",
            },
            entrypoint=["npm"],
            args=["audit", "--json", "--package-lock-only"],
            user="1000:1000",
        )

    def parse(self, raw: str) -> list[NormalizedFinding]:
        data = load_json(raw)
        if data is None:
            return []
        if not isinstance(data, dict) or "vulnerabilities" not in data:
            if isinstance(data, dict) and "error" in data:
                raise ParseError(f"npm audit: {data['error'].get('summary', 'error')}")
            raise ParseError("npm audit: unexpected format")
        out = []
        idx = 0
        for pkg, info in data["vulnerabilities"].items():
            for via in info.get("via") or []:
                if not isinstance(via, dict):
                    continue  # référence transitive vers un autre paquet déjà listé
                url = via.get("url", "")
                ghsa = url.rsplit("/", 1)[-1] if "GHSA-" in url else str(via.get("source", ""))
                fix = info.get("fixAvailable")
                fixed = f"{fix.get('name')}@{fix.get('version')}" if isinstance(fix, dict) else None
                cwe = (via.get("cwe") or [None])[0]
                out.append(
                    NormalizedFinding(
                        tool=self.name,
                        category=self.category,
                        severity=map_severity(via.get("severity")),
                        rule_id=ghsa,
                        title=via.get("title") or ghsa,
                        description=f"Versions affectées : {via.get('range', '?')}",
                        remediation=f"Mettre à jour vers {fixed}." if fixed else "Mettre à jour la dépendance.",
                        file_path="package-lock.json",
                        package=via.get("name") or pkg,
                        installed_version=None,
                        fixed_version=fixed,
                        cwe=cwe,
                        references=[url] if url else [],
                        aliases=[ghsa],
                        raw_index=idx,
                    )
                )
                idx += 1
        return out
