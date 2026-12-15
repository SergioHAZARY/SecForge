"""SAST — Semgrep (`semgrep scan --config auto --json`)."""

from __future__ import annotations

from typing import ClassVar

from app.core.config import Settings
from app.engine.adapters.base import ParseError, ScannerAdapter, Target, load_json, map_severity
from app.engine.normalize import NormalizedFinding
from app.engine.runner import ContainerSpec
from app.engine.workspace import Workspace
from app.models.finding import Category, Severity

# Semgrep : ERROR -> HIGH, WARNING -> MEDIUM, INFO -> LOW ; la confiance/impact peut moduler.
_SEMGREP_SEV = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


class SemgrepAdapter(ScannerAdapter):
    name = "semgrep"
    category = Category.sast
    ok_exit_codes: ClassVar[set[int]] = {0, 1}

    def build(self, ws: Workspace, settings: Settings, target: Target | None = None) -> ContainerSpec:
        args = [
            "semgrep",
            "scan",
            "--config",
            settings.semgrep_config,
            "--json",
            "--quiet",
            "--timeout",
            "30",
            "--max-target-bytes",
            "2000000",
            "--jobs",
            "2",
            "--exclude",
            "node_modules",
            "--exclude",
            ".git",
        ]
        if settings.semgrep_config != "auto":
            args += ["--metrics", "off"]  # --config auto exige l'envoi de métriques à semgrep.dev
        args.append(ws.container_src)
        return ContainerSpec(
            image=settings.image_semgrep,
            args=args,
            mounts=[ws.mount()],
            tool=self.name,
            env={
                "HOME": "/tmp",
                "SEMGREP_SEND_METRICS": "on" if settings.semgrep_config == "auto" else "off",
                "XDG_CONFIG_HOME": "/tmp",
            },
            mem_limit="3g",
        )

    def parse(self, raw: str) -> list[NormalizedFinding]:
        data = load_json(raw)
        if data is None:
            return []
        if not isinstance(data, dict) or "results" not in data:
            raise ParseError("semgrep: unexpected format")
        out: list[NormalizedFinding] = []
        for i, r in enumerate(data["results"]):
            extra = r.get("extra", {})
            meta = extra.get("metadata", {}) or {}
            cwe_list = meta.get("cwe") or []
            cwe = cwe_list[0] if isinstance(cwe_list, list) and cwe_list else (cwe_list or None)
            sev = _SEMGREP_SEV.get(str(meta.get("impact") or extra.get("severity", "")).upper())
            if sev is None:
                sev = map_severity(extra.get("severity"))
            if str(extra.get("severity", "")).upper() == "ERROR" and str(meta.get("confidence", "")).upper() == "HIGH":
                sev = Severity.CRITICAL if str(meta.get("impact", "")).upper() == "HIGH" else Severity.HIGH
            rule = r.get("check_id", "semgrep-rule")
            lines = extra.get("lines")
            out.append(
                NormalizedFinding(
                    tool=self.name,
                    category=self.category,
                    severity=sev,
                    rule_id=rule,
                    title=rule.split(".")[-1].replace("-", " ").capitalize(),
                    description=extra.get("message", ""),
                    remediation=extra.get("fix", "") or "",
                    file_path=r.get("path"),
                    line=(r.get("start") or {}).get("line"),
                    cwe=cwe,
                    owasp_labels=list(meta.get("owasp") or []),
                    references=list(meta.get("references") or [])[:10],
                    context=lines if lines and lines != "requires login" else None,
                    raw_index=i,
                )
            )
        return out
