"""SBOM — Syft au format CycloneDX JSON (inventaire, pas de findings)."""

from __future__ import annotations

from typing import Any

from app.core.config import Settings
from app.engine.adapters.base import ParseError, Target, load_json
from app.engine.runner import ContainerSpec
from app.engine.workspace import Workspace


class SyftSbom:
    name = "syft"

    def build(self, ws: Workspace, settings: Settings, target: Target | None = None) -> ContainerSpec:
        return ContainerSpec(
            image=settings.image_syft,
            tool=self.name,
            mounts=[ws.mount()],
            network="none",
            env={"SYFT_CHECK_FOR_APP_UPDATE": "false", "HOME": "/tmp"},
            args=["scan", f"dir:{ws.container_src}", "-o", "cyclonedx-json", "-q"],
        )

    def parse(self, raw: str) -> dict[str, Any]:
        data = load_json(raw)
        if not isinstance(data, dict) or data.get("bomFormat") != "CycloneDX":
            raise ParseError("syft: not a CycloneDX document")
        return data


def sbom_summary(sbom: dict[str, Any]) -> dict[str, Any]:
    comps = sbom.get("components") or []
    by_type: dict[str, int] = {}
    licenses: dict[str, int] = {}
    for c in comps:
        by_type[c.get("type", "unknown")] = by_type.get(c.get("type", "unknown"), 0) + 1
        for lic in c.get("licenses") or []:
            name = (
                (lic.get("license") or {}).get("id") or (lic.get("license") or {}).get("name") or lic.get("expression")
            )
            if name:
                licenses[name] = licenses.get(name, 0) + 1
    return {
        "components": len(comps),
        "by_type": by_type,
        "top_licenses": dict(sorted(licenses.items(), key=lambda kv: -kv[1])[:10]),
        "spec_version": sbom.get("specVersion"),
    }
