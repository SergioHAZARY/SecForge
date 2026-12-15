"""Trivy : `fs` (dépendances), `config` (IaC / Dockerfile / K8s) et `image` (images de base)."""

from __future__ import annotations

from typing import Any

from app.core.config import Settings
from app.engine.adapters.base import ParseError, ScannerAdapter, Target, load_json, map_severity
from app.engine.normalize import NormalizedFinding
from app.engine.runner import ContainerSpec, Mount
from app.engine.workspace import Workspace
from app.models.finding import Category


def _results(raw: str) -> list[dict[str, Any]]:
    data = load_json(raw)
    if data is None:
        return []
    if not isinstance(data, dict) or ("Results" not in data and "SchemaVersion" not in data):
        raise ParseError("trivy: unexpected format")
    return data.get("Results") or []


def cache_mount(settings: Settings) -> Mount:
    """Cache des bases Trivy : volume nommé (compose/K8s) ou dossier hôte (exécuteur GitHub Actions).
    Un volume Docker créé à la volée appartient à root : le scanner (UID 65532) ne pourrait pas y écrire."""
    kind = "bind" if settings.workspace_mount_type == "bind" else "volume"
    return Mount(source=settings.trivy_cache_volume, target="/cache", read_only=False, kind=kind)


def _base_spec(settings: Settings, ws: Workspace, tool: str, args: list[str]) -> ContainerSpec:
    return ContainerSpec(
        image=settings.image_trivy,
        tool=tool,
        args=args,
        mounts=[ws.mount(), cache_mount(settings)],
        env={
            "TRIVY_CACHE_DIR": "/cache",
            "TRIVY_NO_PROGRESS": "true",
            "HOME": "/tmp",
            "TRIVY_DISABLE_TELEMETRY": "true",
            "TRIVY_DB_REPOSITORY": ",".join(settings.trivy_db_repositories),
            "TRIVY_JAVA_DB_REPOSITORY": ",".join(settings.trivy_java_db_repositories),
        },
        mem_limit="3g",
    )


def _vuln_findings(tool: str, category: Category, results: list[dict[str, Any]]) -> list[NormalizedFinding]:
    out = []
    idx = 0
    for res in results:
        target = res.get("Target")
        for v in res.get("Vulnerabilities") or []:
            vid = v.get("VulnerabilityID", "")
            cwes = v.get("CweIDs") or []
            out.append(
                NormalizedFinding(
                    tool=tool,
                    category=category,
                    severity=map_severity(v.get("Severity")),
                    rule_id=vid,
                    title=v.get("Title") or f"{vid} in {v.get('PkgName')}",
                    description=(v.get("Description") or "")[:4000],
                    remediation=(
                        f"Mettre à jour {v.get('PkgName')} vers {v['FixedVersion']}."
                        if v.get("FixedVersion")
                        else "Aucun correctif publié : évaluer l'exposition ou remplacer le composant."
                    ),
                    file_path=target,
                    package=v.get("PkgName"),
                    installed_version=v.get("InstalledVersion"),
                    fixed_version=v.get("FixedVersion"),
                    cwe=cwes[0] if cwes else None,
                    references=([v["PrimaryURL"]] if v.get("PrimaryURL") else []) + list(v.get("References") or [])[:5],
                    aliases=[vid],
                    raw_index=idx,
                )
            )
            idx += 1
    return out


class TrivyFsAdapter(ScannerAdapter):
    name = "trivy-fs"
    category = Category.dependency

    def build(self, ws: Workspace, settings: Settings, target: Target | None = None) -> ContainerSpec:
        return _base_spec(
            settings,
            ws,
            self.name,
            [
                "fs",
                "--scanners",
                "vuln",
                "--format",
                "json",
                "--quiet",
                "--skip-dirs",
                "**/node_modules",
                ws.container_src,
            ],
        )

    def parse(self, raw: str) -> list[NormalizedFinding]:
        return _vuln_findings(self.name, self.category, _results(raw))


class TrivyImageAdapter(ScannerAdapter):
    """Analyse des images de base (FROM) depuis le registre, sans exécuter de build non fiable."""

    name = "trivy-image"
    category = Category.image

    def build(self, ws: Workspace, settings: Settings, target: Target | None = None) -> ContainerSpec:
        if target is None:
            raise ValueError("trivy-image requires a target image")
        source = ["--input", target.path] if target.path.endswith(".tar") else ["--image-src", "remote", target.path]
        return _base_spec(
            settings, ws, self.name, ["image", "--scanners", "vuln", "--format", "json", "--quiet", *source]
        )

    def parse(self, raw: str) -> list[NormalizedFinding]:
        return _vuln_findings(self.name, self.category, _results(raw))


class TrivyConfigAdapter(ScannerAdapter):
    name = "trivy-config"
    category = Category.iac

    def build(self, ws: Workspace, settings: Settings, target: Target | None = None) -> ContainerSpec:
        return _base_spec(settings, ws, self.name, ["config", "--format", "json", "--quiet", ws.container_src])

    def parse(self, raw: str) -> list[NormalizedFinding]:
        out = []
        idx = 0
        for res in _results(raw):
            for m in res.get("Misconfigurations") or []:
                if m.get("Status", "FAIL") != "FAIL":
                    continue
                cause = m.get("CauseMetadata") or {}
                rule = m.get("AVDID") or m.get("ID") or "trivy-misconfig"
                out.append(
                    NormalizedFinding(
                        tool=self.name,
                        category=self.category,
                        severity=map_severity(m.get("Severity")),
                        rule_id=rule,
                        title=m.get("Title") or rule,
                        description=f"{m.get('Description', '')}\n{m.get('Message', '')}".strip(),
                        remediation=m.get("Resolution", ""),
                        file_path=res.get("Target"),
                        line=cause.get("StartLine"),
                        references=([m["PrimaryURL"]] if m.get("PrimaryURL") else []),
                        context=f"{cause.get('Resource', '')}:{m.get('Message', '')}",
                        raw_index=idx,
                    )
                )
                idx += 1
        return out
