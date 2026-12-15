"""Quels findings savons-nous corriger automatiquement, et comment.

Seuls des correctifs mécaniques, vérifiables à la relecture et sans changement de comportement attendu
sont proposés. Les autres findings gardent leur remédiation textuelle.
"""

from __future__ import annotations

import enum
import re
from typing import Any, Protocol

from app.models.finding import Category

GHA_PIN_RULES = ("github-actions-mutable-action-tag", "third-party-action-not-pinned-to-commit-sha")
DEPENDABOT_COOLDOWN_RULES = ("dependabot-missing-cooldown",)
NPM_MANIFESTS = {"package-lock.json", "npm-shrinkwrap.json", "package.json"}
REQUIREMENTS_RE = re.compile(r"requirements[\w.-]*\.txt")


class FixKind(enum.StrEnum):
    npm_audit_fix = "npm_audit_fix"  # npm audit fix --package-lock-only (versions compatibles)
    pip_pin = "pip_pin"  # requirements*.txt : pkg==version corrigée
    gha_pin = "gha_pin"  # uses: owner/action@<sha> # tag
    dependabot_cooldown = "dependabot_cooldown"  # cooldown: default-days: 7


class FindingLike(Protocol):
    category: Any
    rule_id: str
    file_path: str | None
    package: str | None
    fixed_version: str | None


def _basename(path: str | None) -> str:
    return (path or "").replace("\\", "/").rsplit("/", 1)[-1]


def fix_kind(f: FindingLike) -> FixKind | None:
    category = Category(f.category)
    name = _basename(f.file_path)
    rule = f.rule_id or ""
    if category == Category.dependency:
        if name in NPM_MANIFESTS:
            return FixKind.npm_audit_fix
        if REQUIREMENTS_RE.fullmatch(name) and f.package and first_version(f.fixed_version):
            return FixKind.pip_pin
    if category == Category.sast:
        path = (f.file_path or "").replace("\\", "/")
        if rule.endswith(GHA_PIN_RULES) and path.startswith(".github/workflows/"):
            return FixKind.gha_pin
        if rule.endswith(DEPENDABOT_COOLDOWN_RULES) and name in {"dependabot.yml", "dependabot.yaml"}:
            return FixKind.dependabot_cooldown
    return None


VERSION_RE = re.compile(r"[0-9][0-9A-Za-z.+!-]{0,40}")


def first_version(value: str | None) -> str | None:
    """Première version corrigée d'une liste (« 2.2.2, 3.0.1 ») ; None si rien d'exploitable."""
    for token in re.split(r"[,\s|]+", value or ""):
        token = token.strip().lstrip("=>~^v")
        if VERSION_RE.fullmatch(token):
            return token
    return None


def plan_item(f: Any) -> dict[str, Any] | None:
    kind = fix_kind(f)
    if kind is None:
        return None
    return {
        "finding_id": str(f.id),
        "kind": kind.value,
        "file_path": f.file_path,
        "line": f.line,
        "package": f.package,
        "installed_version": f.installed_version,
        "fixed_version": first_version(f.fixed_version),
        "rule_id": f.rule_id,
        "title": (f.title or "")[:200],
    }
