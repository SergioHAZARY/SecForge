"""Transport du résultat d'un scan entre l'exécuteur distant (GitHub Actions) et l'API.

Le résultat (findings normalisés, SBOM, exécutions d'outils, sorties brutes) est sérialisé en JSON puis
compressé en gzip. Les plateformes serverless limitent la taille des requêtes (≈ 4,5 Mo sur Vercel) :
si nécessaire, les sorties brutes les plus volumineuses sont écartées en premier (les findings, eux,
ne sont jamais tronqués). Côté API, la décompression est bornée pour neutraliser les « gzip bombs ».
"""

from __future__ import annotations

import gzip
import json
import zlib
from dataclasses import asdict, fields
from datetime import datetime
from typing import Any

from app.engine.normalize import NormalizedFinding
from app.engine.orchestrator import PipelineResult, ToolRunReport
from app.models.finding import Category, Severity

FORMAT_VERSION = 1
MAX_COMPRESSED_BYTES = 4_000_000
MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024
MAX_FINDINGS = 20_000


class PayloadError(ValueError):
    """Charge utile invalide (format, taille, champs)."""


def _dt(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _parse_dt(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value))
    except ValueError as exc:
        raise PayloadError("invalid datetime") from exc


def result_to_dict(result: PipelineResult, commit_sha: str | None) -> dict[str, Any]:
    findings = []
    for f in result.findings:
        d = asdict(f)
        d["category"] = f.category.value
        d["severity"] = f.severity.value
        findings.append(d)
    runs = []
    for r in result.tool_runs:
        d = asdict(r)
        d["started_at"] = _dt(r.started_at)
        d["finished_at"] = _dt(r.finished_at)
        runs.append(d)
    return {
        "version": FORMAT_VERSION,
        "commit_sha": commit_sha,
        "findings": findings,
        "sbom": result.sbom,
        "tool_runs": runs,
        "raw_outputs": result.raw_outputs,
        "ecosystems": result.ecosystems,
    }


def encode(result: PipelineResult, commit_sha: str | None, limit: int = MAX_COMPRESSED_BYTES) -> bytes:
    """JSON + gzip ; écarte les sorties brutes (puis le SBOM) jusqu'à tenir sous `limit` octets."""
    data = result_to_dict(result, commit_sha)
    raw: dict[str, Any] = dict(data["raw_outputs"] or {})
    sizes = sorted(raw, key=lambda k: len(json.dumps(raw[k])), reverse=True)
    while True:
        data["raw_outputs"] = raw
        blob = gzip.compress(json.dumps(data, separators=(",", ":")).encode(), compresslevel=9)
        if len(blob) <= limit:
            return blob
        if sizes:
            raw.pop(sizes.pop(0), None)
            data.setdefault("dropped", []).append("raw_output")
        elif data.get("sbom") is not None:
            data["sbom"] = None
            data.setdefault("dropped", []).append("sbom")
        else:
            raise PayloadError("result too large even without raw outputs")


def decode(blob: bytes) -> tuple[PipelineResult, str | None]:
    """Décompression bornée + validation stricte des champs ; renvoie (résultat, commit)."""
    try:
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        text = d.decompress(blob, MAX_DECOMPRESSED_BYTES)
        if d.unconsumed_tail:
            raise PayloadError("payload too large once decompressed")
        data = json.loads(text)
    except (zlib.error, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PayloadError("invalid gzip/json payload") from exc
    if not isinstance(data, dict) or data.get("version") != FORMAT_VERSION:
        raise PayloadError("unsupported payload version")
    raw_findings = data.get("findings") or []
    if not isinstance(raw_findings, list) or len(raw_findings) > MAX_FINDINGS:
        raise PayloadError("invalid findings list")

    allowed = {f.name for f in fields(NormalizedFinding)}
    findings: list[NormalizedFinding] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            raise PayloadError("invalid finding")
        kwargs = {k: v for k, v in item.items() if k in allowed}
        try:
            kwargs["category"] = Category(kwargs["category"])
            kwargs["severity"] = Severity(kwargs["severity"])
            nf = NormalizedFinding(**kwargs)
        except (KeyError, TypeError, ValueError) as exc:
            raise PayloadError("invalid finding fields") from exc
        # L'empreinte est recalculée côté serveur : on ne fait pas confiance à celle transmise.
        nf.fingerprint = ""
        findings.append(nf.finalize())

    run_fields = {f.name for f in fields(ToolRunReport)}
    runs: list[ToolRunReport] = []
    for item in data.get("tool_runs") or []:
        if not isinstance(item, dict):
            raise PayloadError("invalid tool run")
        kwargs = {k: v for k, v in item.items() if k in run_fields}
        kwargs["started_at"] = _parse_dt(kwargs.get("started_at"))
        kwargs["finished_at"] = _parse_dt(kwargs.get("finished_at"))
        try:
            runs.append(ToolRunReport(**kwargs))
        except TypeError as exc:
            raise PayloadError("invalid tool run fields") from exc
        if runs[-1].status not in {"success", "failed", "skipped", "running"}:
            raise PayloadError("invalid tool run status")

    sbom = data.get("sbom")
    raw_outputs = data.get("raw_outputs") or {}
    ecosystems = data.get("ecosystems") or []
    commit = data.get("commit_sha")
    if sbom is not None and not isinstance(sbom, dict):
        raise PayloadError("invalid sbom")
    if not isinstance(raw_outputs, dict) or not isinstance(ecosystems, list):
        raise PayloadError("invalid raw outputs / ecosystems")
    if commit is not None and (not isinstance(commit, str) or len(commit) > 64):
        raise PayloadError("invalid commit sha")
    result = PipelineResult(
        findings=findings,
        sbom=sbom,
        tool_runs=runs,
        raw_outputs={str(k)[:80]: v for k, v in raw_outputs.items()},
        ecosystems=[str(e)[:40] for e in ecosystems][:50],
    )
    return result, commit
