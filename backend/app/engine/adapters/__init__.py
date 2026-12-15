from app.engine.adapters.base import ParseError, ScannerAdapter, Target
from app.engine.adapters.checkov import CheckovAdapter
from app.engine.adapters.ecosystem import NpmAuditAdapter, PipAuditAdapter
from app.engine.adapters.gitleaks import GitleaksAdapter
from app.engine.adapters.semgrep import SemgrepAdapter
from app.engine.adapters.syft import SyftSbom, sbom_summary
from app.engine.adapters.trivy import TrivyConfigAdapter, TrivyFsAdapter, TrivyImageAdapter

ADAPTERS: dict[str, ScannerAdapter] = {
    a.name: a
    for a in (
        SemgrepAdapter(),
        GitleaksAdapter(),
        TrivyFsAdapter(),
        TrivyConfigAdapter(),
        TrivyImageAdapter(),
        CheckovAdapter(),
        PipAuditAdapter(),
        NpmAuditAdapter(),
    )
}

__all__ = ["ADAPTERS", "ParseError", "ScannerAdapter", "SyftSbom", "Target", "sbom_summary"]
