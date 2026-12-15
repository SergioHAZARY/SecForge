"""Contrat commun des adaptateurs de scanners."""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, ClassVar

from app.core.config import Settings
from app.engine.normalize import NormalizedFinding
from app.engine.runner import ContainerSpec
from app.engine.workspace import Workspace
from app.models.finding import Category, Severity

SEVERITY_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "error": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "warning": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "informational": Severity.INFO,
    "note": Severity.INFO,
    "negligible": Severity.INFO,
    "unknown": Severity.MEDIUM,
}


def map_severity(value: str | None, default: Severity = Severity.MEDIUM) -> Severity:
    if not value:
        return default
    return SEVERITY_MAP.get(str(value).strip().lower(), default)


class ParseError(ValueError):
    pass


def load_json(raw: str) -> Any:
    raw = raw.strip()
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        # Certains outils préfixent la sortie de bannières : on repart du premier objet JSON.
        for opener in ("{", "["):
            idx = raw.find(opener)
            if idx >= 0:
                try:
                    return json.loads(raw[idx:])
                except json.JSONDecodeError:
                    continue
        raise ParseError("invalid JSON output") from None


@dataclass
class Target:
    """Une cible d'analyse (fichier de dépendances, image de base...)."""

    path: str  # chemin conteneur ou référence d'image
    label: str = ""


class ScannerAdapter(ABC):
    name: ClassVar[str]
    category: ClassVar[Category]
    # Codes de sortie « normaux » (certains outils sortent en 1 quand ils trouvent des problèmes).
    ok_exit_codes: ClassVar[set[int]] = {0}

    @abstractmethod
    def build(self, ws: Workspace, settings: Settings, target: Target | None = None) -> ContainerSpec: ...

    @abstractmethod
    def parse(self, raw: str) -> list[NormalizedFinding]: ...
