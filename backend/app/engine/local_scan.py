"""Analyse locale d'un dossier avec le moteur SecForge (scanners en conteneurs Docker).

Utilisé par `make scan-self` : SecForge s'analyse lui-même avec ses propres adaptateurs,
sa normalisation, sa déduplication et sa security gate. Aucune base de données requise.

    python -m app.engine.local_scan <dossier> [--fail-on CRITICAL] [--exclude demo] [--sarif out.sarif]
"""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import sys
import tempfile
import uuid
from pathlib import Path
from types import SimpleNamespace

from app.core.config import get_settings
from app.engine import aggregation as agg
from app.engine.orchestrator import run_pipeline
from app.engine.runner import DockerRunner
from app.engine.workspace import SKIP_DIRS, Workspace
from app.models.finding import FindingStatus, Severity

ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


def _copy(src: Path, dst: Path, excludes: list[str]) -> None:
    ignore_names = set(SKIP_DIRS) | {".git"}

    def ignore(directory: str, names: list[str]) -> set[str]:
        rel = Path(directory).resolve().relative_to(src.resolve())
        out = {n for n in names if n in ignore_names}
        out |= {n for n in names if any((rel / n).as_posix().startswith(e.rstrip("/")) for e in excludes)}
        return out

    shutil.copytree(src, dst, ignore=ignore, symlinks=False)


async def scan_local(path: Path, excludes: list[str]) -> list:
    settings = get_settings()
    root = Path(tempfile.mkdtemp(prefix="secforge-local-"))
    settings.workspace_root = str(root)
    settings.workspace_mount_type = "bind"
    settings.scanner_network = "bridge"
    ws = Workspace(scan_id=uuid.uuid4(), root=root / "scan")
    ws.root.mkdir()
    _copy(path, ws.src, excludes)
    # Les conteneurs voient le workspace sous /workspaces/<scan_id>/src
    ws.scan_id = "scan"  # type: ignore[assignment]
    try:
        result = await run_pipeline(ws, DockerRunner())
    finally:
        shutil.rmtree(root, ignore_errors=True)
    for run in result.tool_runs:
        state = "ok " if run.status == "success" else "ERR"
        print(f"[{state}] {run.tool:<32} {run.findings_count:>4} findings  {run.error or ''}", file=sys.stderr)
    return result.findings


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("path", type=Path)
    parser.add_argument("--fail-on", default="CRITICAL", choices=ORDER)
    parser.add_argument("--exclude", action="append", default=[])
    parser.add_argument("--json", type=Path, help="export JSON des findings normalisés")
    args = parser.parse_args()
    findings = asyncio.run(scan_local(args.path.resolve(), args.exclude))
    rows = [
        SimpleNamespace(
            severity=f.severity,
            category=f.category,
            status=FindingStatus.open,
            fingerprint=f.fingerprint,
            owasp_top10_2021=f.owasp_top10_2021,
        )
        for f in findings
    ]
    counts = agg.severity_counts(rows)
    gate = agg.evaluate_gate(rows, Severity(args.fail_on))
    print(json.dumps({"severity_counts": counts, "risk_score": agg.risk_score(rows), "gate": gate.value}))
    for f in sorted(findings, key=lambda x: ORDER.index(x.severity.value))[:50]:
        print(f"{f.severity.value:<8} {f.tool:<12} {f.file_path or ''}:{f.line or ''} {f.title}", file=sys.stderr)
    if args.json:
        args.json.write_text(
            json.dumps(
                [f.__dict__ | {"severity": f.severity.value, "category": f.category.value} for f in findings],
                default=str,
                indent=2,
            )
        )
    sys.exit(1 if gate.value in ("failed", "blocked") else 0)


if __name__ == "__main__":
    main()
