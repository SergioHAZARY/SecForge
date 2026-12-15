"""Veille vulnérabilités : CVE présentes dans les projets, croisées avec le catalogue CISA KEV."""

from __future__ import annotations

from datetime import date
from typing import Any

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field
from sqlalchemy import select

from app.api.access import visible_projects
from app.api.audit import audit
from app.api.deps import AdminUser, CurrentUser, SessionDep
from app.core.errors import AppError
from app.models.finding import SEVERITY_ORDER, Category, Finding, FindingStatus
from app.models.project import Project
from app.models.scan import Scan, ScanStatus
from app.models.soc import KevEntry

router = APIRouter(prefix="/veille", tags=["veille"])


class KevImport(BaseModel):
    """Contenu JSON du flux officiel « known_exploited_vulnerabilities.json » (CISA)."""

    vulnerabilities: list[dict[str, Any]] = Field(max_length=50_000)


def _date(value: Any) -> date | None:
    try:
        return date.fromisoformat(str(value)) if value else None
    except ValueError:
        return None


@router.post("/kev")
async def import_kev(data: KevImport, request: Request, session: SessionDep, admin: AdminUser) -> dict[str, int]:
    imported = 0
    for v in data.vulnerabilities:
        cve = str(v.get("cveID", "")).upper()
        if not cve.startswith("CVE-") or len(cve) > 32:
            continue
        entry = await session.get(KevEntry, cve) or KevEntry(cve_id=cve)
        entry.vendor = str(v.get("vendorProject", ""))[:200]
        entry.product = str(v.get("product", ""))[:200]
        entry.name = str(v.get("vulnerabilityName", ""))[:500]
        entry.date_added = _date(v.get("dateAdded"))
        entry.due_date = _date(v.get("dueDate"))
        entry.known_ransomware = str(v.get("knownRansomwareCampaignUse", "")).lower() == "known"
        session.add(entry)
        imported += 1
    if not imported:
        raise AppError(422, "invalid_rule", reason="no valid KEV entry")
    await audit(session, request, "veille.kev_import", admin.id, details={"count": imported})
    await session.commit()
    return {"imported": imported}


@router.get("/vulnerabilities")
async def vulnerabilities(session: SessionDep, user: CurrentUser) -> dict[str, Any]:
    projects = {
        p.id: p for p in (await session.scalars(select(Project).where(Project.id.in_(visible_projects(user))))).all()
    }
    latest: dict[Any, Scan] = {}
    for s in (
        await session.scalars(
            select(Scan)
            .where(Scan.project_id.in_(list(projects)), Scan.status == ScanStatus.completed)
            .order_by(Scan.created_at.desc())
        )
    ).all():
        latest.setdefault(s.project_id, s)
    findings = (
        (
            await session.scalars(
                select(Finding).where(
                    Finding.scan_id.in_([s.id for s in latest.values()]),
                    Finding.category.in_([Category.dependency, Category.image]),
                    Finding.status.in_([FindingStatus.open, FindingStatus.triaged, FindingStatus.accepted]),
                )
            )
        ).all()
        if latest
        else []
    )
    kev = {k.cve_id: k for k in (await session.scalars(select(KevEntry))).all()}
    by_vuln: dict[str, dict[str, Any]] = {}
    for f in findings:
        key = f.rule_id
        item = by_vuln.setdefault(
            key,
            {
                "id": key,
                "title": f.title,
                "severity": f.severity.value,
                "packages": set(),
                "projects": set(),
                "fixed_version": f.fixed_version,
                "first_seen": f.first_seen,
                "kev": None,
            },
        )
        item["packages"].add(f"{f.package}@{f.installed_version or '?'}")
        item["projects"].add(projects[f.project_id].name)
        if SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[type(f.severity)(item["severity"])]:
            item["severity"] = f.severity.value
        item["first_seen"] = min(item["first_seen"], f.first_seen)
        if key in kev:
            k = kev[key]
            item["kev"] = {
                "date_added": k.date_added,
                "due_date": k.due_date,
                "ransomware": k.known_ransomware,
                "name": k.name,
            }
    items = sorted(
        by_vuln.values(),
        key=lambda i: (
            i["kev"] is None,
            -{"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(i["severity"], 0),
            i["id"],
        ),
    )
    for i in items:
        i["packages"], i["projects"] = sorted(i["packages"]), sorted(i["projects"])
    return {
        "total": len(items),
        "kev_matches": sum(1 for i in items if i["kev"]),
        "kev_catalog_size": len(kev),
        "items": items[:1000],
    }
