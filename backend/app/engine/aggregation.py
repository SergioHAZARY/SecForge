"""Agrégation : compteurs, score de risque, security gate, tendance entre scans."""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from app.models.finding import Category, FindingStatus, Severity
from app.models.scan import Gate

SEVERITY_WEIGHTS = {
    Severity.CRITICAL: 10.0,
    Severity.HIGH: 5.0,
    Severity.MEDIUM: 2.0,
    Severity.LOW: 0.5,
    Severity.INFO: 0.0,
}
ACTIVE = {FindingStatus.open, FindingStatus.triaged}
GRADES = [(10, "A"), (30, "B"), (50, "C"), (70, "D"), (85, "E"), (101, "F")]


class FindingLike(Protocol):
    @property
    def severity(self) -> Severity: ...
    @property
    def category(self) -> Category: ...
    @property
    def status(self) -> FindingStatus: ...
    @property
    def fingerprint(self) -> str: ...
    @property
    def owasp_top10_2021(self) -> str | None: ...


def severity_counts(findings: Iterable[Any], active_only: bool = True) -> dict[str, int]:
    c = Counter(f.severity.value for f in findings if not active_only or f.status in ACTIVE)
    return {s.value: c.get(s.value, 0) for s in Severity}


def category_counts(findings: Iterable[Any]) -> dict[str, int]:
    c = Counter(f.category.value for f in findings if f.status in ACTIVE)
    return {cat.value: c.get(cat.value, 0) for cat in Category}


def owasp_counts(findings: Iterable[Any]) -> dict[str, int]:
    c = Counter(f.owasp_top10_2021 for f in findings if f.status in ACTIVE and f.owasp_top10_2021)
    return dict(sorted(c.items()))


def risk_score(findings: Iterable[Any]) -> int:
    """Score 0-100 saturant : 100 * (1 - e^(-somme_pondérée / 50)). Ne compte que les findings actifs."""
    total = sum(SEVERITY_WEIGHTS[f.severity] for f in findings if f.status in ACTIVE)
    return round(100 * (1 - math.exp(-total / 50)))


def risk_grade(score: int) -> str:
    return next(g for limit, g in GRADES if score < limit)


def evaluate_gate(findings: Sequence[Any], fail_on: Severity = Severity.CRITICAL) -> Gate:
    """Security gate (cf. schéma du pipeline) :
    - blocked   : au moins un secret actif (fuite = arrêt immédiat de la chaîne) ;
    - failed    : au moins un finding actif >= seuil (CRITICAL par défaut) ;
    - exception : des findings >= seuil existent mais tous sont acceptés (risque documenté) ;
    - warning   : findings HIGH actifs ;
    - passed    : sinon.
    """
    order = {Severity.CRITICAL: 4, Severity.HIGH: 3, Severity.MEDIUM: 2, Severity.LOW: 1, Severity.INFO: 0}
    active = [f for f in findings if f.status in ACTIVE]
    if any(f.category == Category.secret for f in active):
        return Gate.blocked
    if any(order[f.severity] >= order[fail_on] for f in active):
        return Gate.failed
    if any(order[f.severity] >= order[fail_on] and f.status == FindingStatus.accepted for f in findings):
        return Gate.exception
    if any(f.severity == Severity.HIGH for f in active):
        return Gate.warning
    return Gate.passed


@dataclass
class Trend:
    new: list[str]
    resolved: list[str]
    persistent: list[str]

    def as_dict(self) -> dict[str, int | str]:
        if self.new and not self.resolved:
            badge = "worse"
        elif self.resolved and not self.new:
            badge = "better"
        elif not self.new and not self.resolved:
            badge = "stable"
        else:
            badge = "mixed"
        return {
            "new": len(self.new),
            "resolved": len(self.resolved),
            "persistent": len(self.persistent),
            "badge": badge,
        }


def compute_trend(current: set[str], previous: set[str] | None) -> Trend:
    if previous is None:
        return Trend(new=sorted(current), resolved=[], persistent=[])
    return Trend(
        new=sorted(current - previous), resolved=sorted(previous - current), persistent=sorted(current & previous)
    )
