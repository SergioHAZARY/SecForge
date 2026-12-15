"""Liste filtrable/triable des findings, détail, triage avec piste d'audit."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Query, Request
from sqlalchemy import case, func, or_, select

from app.api.access import get_finding, get_scan
from app.api.audit import audit
from app.api.deps import CurrentUser, SessionDep
from app.core.errors import AppError
from app.models.finding import Category, Finding, FindingAudit, FindingStatus, Severity, TriageDecision
from app.models.scan import ScanArtifact
from app.models.soc import KevEntry
from app.schemas.scans import AuditOut, FindingDetail, FindingOut, FindingPage, TriageIn

router = APIRouter(tags=["findings"])

SEV_RANK = case({"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}, value=Finding.severity)
SORTS = {
    "severity": SEV_RANK,
    "title": Finding.title,
    "file_path": Finding.file_path,
    "tool": Finding.tool,
    "category": Finding.category,
    "status": Finding.status,
    "first_seen": Finding.first_seen,
    "package": Finding.package,
}


@router.get("/scans/{scan_id}/findings", response_model=FindingPage)
async def list_findings(
    scan_id: uuid.UUID,
    session: SessionDep,
    user: CurrentUser,
    severity: list[Severity] = Query(default=[]),
    category: list[Category] = Query(default=[]),
    tool: list[str] = Query(default=[]),
    status: list[FindingStatus] = Query(default=[]),
    q: str | None = Query(default=None, max_length=200),
    owasp: str | None = Query(default=None, max_length=64),
    sort: Literal["severity", "title", "file_path", "tool", "category", "status", "first_seen", "package"] = "severity",
    order: Literal["asc", "desc"] = "desc",
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
) -> FindingPage:
    scan = await get_scan(session, user, scan_id)
    base = select(Finding).where(Finding.scan_id == scan.id)
    if severity:
        base = base.where(Finding.severity.in_(severity))
    if category:
        base = base.where(Finding.category.in_(category))
    if tool:
        base = base.where(Finding.tool.in_(tool))
    if status:
        base = base.where(Finding.status.in_(status))
    if owasp:
        base = base.where(Finding.owasp_top10_2021.startswith(owasp))
    if q:
        like = f"%{q.lower()}%"  # paramètre lié : pas d'injection
        base = base.where(
            or_(
                func.lower(Finding.title).like(like),
                func.lower(Finding.file_path).like(like),
                func.lower(Finding.package).like(like),
                func.lower(Finding.rule_id).like(like),
                func.lower(Finding.cwe).like(like),
            )
        )
    total = await session.scalar(select(func.count()).select_from(base.subquery())) or 0
    col = SORTS[sort]
    ordered = base.order_by(col.desc() if order == "desc" else col.asc(), Finding.id)
    items = (await session.scalars(ordered.offset((page - 1) * page_size).limit(page_size))).all()
    facets: dict[str, dict[str, int]] = {}
    for name, column in (
        ("severity", Finding.severity),
        ("category", Finding.category),
        ("tool", Finding.tool),
        ("status", Finding.status),
    ):
        rows = await session.execute(select(column, func.count()).where(Finding.scan_id == scan.id).group_by(column))
        facets[name] = {str(getattr(k, "value", k)): v for k, v in rows.all()}
    return FindingPage(
        items=[FindingOut.model_validate(i) for i in items], total=total, page=page, page_size=page_size, facets=facets
    )


@router.get("/findings/{finding_id}", response_model=FindingDetail)
async def finding_detail(finding_id: uuid.UUID, session: SessionDep, user: CurrentUser) -> FindingDetail:
    f = await get_finding(session, user, finding_id)
    audit_rows = (
        await session.scalars(
            select(FindingAudit)
            .where(FindingAudit.project_id == f.project_id, FindingAudit.fingerprint == f.fingerprint)
            .order_by(FindingAudit.created_at.desc())
        )
    ).all()
    raw = None
    if f.raw_ref and "#" in f.raw_ref:
        art_id, idx = f.raw_ref.split("#", 1)
        art = await session.get(ScanArtifact, uuid.UUID(art_id))
        raw = _extract_raw(art.content if art else None, f.tool, int(idx))
    kev = False
    cves = [r for r in [f.rule_id] if r.startswith("CVE-")]
    if cves:
        kev = await session.get(KevEntry, cves[0]) is not None
    decision = await session.scalar(
        select(TriageDecision).where(
            TriageDecision.project_id == f.project_id, TriageDecision.fingerprint == f.fingerprint
        )
    )
    return FindingDetail.model_validate(f).model_copy(
        update={
            "audit": [AuditOut.model_validate(a) for a in audit_rows],
            "raw": raw,
            "kev": kev,
            "expires_at": decision.expires_at if decision else None,
        }
    )


def _extract_raw(content: object, tool: str, idx: int) -> object:
    """Retrouve l'entrée brute de l'outil (sans jamais renvoyer de secret : Gitleaks tourne en --redact)."""
    try:
        if tool == "semgrep" and isinstance(content, dict):
            return content["results"][idx]
        if tool == "gitleaks" and isinstance(content, list):
            entry = dict(content[idx])
            entry.pop("Secret", None)
            entry.pop("Match", None)
            return entry
        if tool.startswith("trivy") and isinstance(content, dict):
            flat = [v for r in content.get("Results") or [] for v in (r.get("Vulnerabilities") or [])] or [
                m
                for r in content.get("Results") or []
                for m in (r.get("Misconfigurations") or [])
                if m.get("Status", "FAIL") == "FAIL"
            ]
            return flat[idx]
        if tool == "checkov":
            reports: list[Any] = content if isinstance(content, list) else [content]
            flat = [c for r in reports for c in ((r or {}).get("results") or {}).get("failed_checks") or []]
            return flat[idx]
        if tool == "pip-audit" and isinstance(content, dict):
            flat = [
                dict(v, package=d["name"], version=d["version"])
                for d in content["dependencies"]
                for v in d.get("vulns") or []
            ]
            return flat[idx]
    except (IndexError, KeyError, TypeError):
        return None
    return None


@router.patch("/findings/{finding_id}", response_model=FindingOut)
async def triage_finding(
    finding_id: uuid.UUID, data: TriageIn, request: Request, session: SessionDep, user: CurrentUser
) -> Finding:
    f = await get_finding(session, user, finding_id)
    if data.status in (FindingStatus.false_positive, FindingStatus.accepted) and len(data.justification.strip()) < 10:
        raise AppError(422, "justification_required")
    expires = data.expires_at
    if data.status == FindingStatus.accepted:
        now = datetime.now(UTC)
        expires = expires or now + timedelta(days=90)
        expires = expires if expires.tzinfo else expires.replace(tzinfo=UTC)
        expires = min(expires, now + timedelta(days=365))  # exception de risque bornée à 1 an
    else:
        expires = None
    previous = f.status
    f.status = data.status
    decision = await session.scalar(
        select(TriageDecision).where(
            TriageDecision.project_id == f.project_id, TriageDecision.fingerprint == f.fingerprint
        )
    )
    if decision is None:
        decision = TriageDecision(project_id=f.project_id, fingerprint=f.fingerprint, status=data.status)
        session.add(decision)
    decision.status = data.status
    decision.justification = data.justification
    decision.expires_at = expires
    decision.decided_by = user.id
    session.add(
        FindingAudit(
            finding_id=f.id,
            project_id=f.project_id,
            fingerprint=f.fingerprint,
            user_id=user.id,
            from_status=previous.value,
            to_status=data.status.value,
            justification=data.justification,
        )
    )
    await audit(
        session,
        request,
        "finding.triage",
        user.id,
        "finding",
        str(f.id),
        {"from": previous.value, "to": data.status.value},
    )
    await session.commit()
    return f


@router.get("/findings/{finding_id}/audit", response_model=list[AuditOut])
async def finding_audit(finding_id: uuid.UUID, session: SessionDep, user: CurrentUser) -> list[FindingAudit]:
    f = await get_finding(session, user, finding_id)
    return list(
        (
            await session.scalars(
                select(FindingAudit)
                .where(FindingAudit.project_id == f.project_id, FindingAudit.fingerprint == f.fingerprint)
                .order_by(FindingAudit.created_at.desc())
            )
        ).all()
    )
