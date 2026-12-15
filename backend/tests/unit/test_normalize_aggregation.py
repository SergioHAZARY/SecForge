from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from app.engine import aggregation as agg
from app.engine.adapters import ADAPTERS
from app.engine.detect import detect, parse_base_images
from app.engine.normalize import NormalizedFinding, deduplicate, normalize_path, read_context
from app.engine.owasp import normalize_cwe, owasp_for, owasp_from_cwe
from app.models.finding import Category, FindingStatus, Severity
from app.models.scan import Gate

FIX = Path(__file__).parent.parent / "fixtures" / "scanners"
DEMO = Path(__file__).resolve().parents[3] / "demo" / "vulnerable-app"


def nf(**kw) -> NormalizedFinding:
    base = {"tool": "t", "category": Category.sast, "severity": Severity.MEDIUM, "rule_id": "r", "title": "x"}
    base.update(kw)
    return NormalizedFinding(**base).finalize()


def test_fingerprint_stable_across_line_shift_when_context_known():
    a = nf(file_path="a.py", line=10, context="  eval(x)  ")
    b = nf(file_path="a.py", line=42, context="eval(x)")
    assert a.fingerprint == b.fingerprint
    c = nf(file_path="a.py", line=42, context="eval(y)")
    assert c.fingerprint != a.fingerprint


def test_fingerprint_independent_of_tool_for_dependencies():
    trivy = nf(
        tool="trivy-fs",
        category=Category.dependency,
        rule_id="CVE-2020-1747",
        package="PyYAML",
        installed_version="5.3",
        severity=Severity.CRITICAL,
        fixed_version="5.3.1",
        aliases=["CVE-2020-1747"],
    )
    pipa = nf(
        tool="pip-audit",
        category=Category.dependency,
        rule_id="PYSEC-2020-96",
        package="pyyaml",
        installed_version="5.3",
        severity=Severity.HIGH,
        aliases=["GHSA-6757-jp84-gxfx", "CVE-2020-1747"],
    )
    assert trivy.fingerprint == pipa.fingerprint
    merged = deduplicate([pipa, trivy])
    assert len(merged) == 1
    m = merged[0]
    assert m.severity == Severity.CRITICAL and m.fixed_version == "5.3.1" and m.tools == ["pip-audit", "trivy-fs"]


def test_cross_tool_dedup_on_real_fixtures():
    trivy = [f.finalize() for f in ADAPTERS["trivy-fs"].parse((FIX / "trivy_fs.json").read_text())]
    pipa = [f.finalize() for f in ADAPTERS["pip-audit"].parse((FIX / "pip_audit.json").read_text())]
    merged = deduplicate(trivy + pipa)
    assert len(merged) < len(trivy) + len(pipa)
    both = [f for f in merged if len(f.tools) == 2]
    assert any(f.vuln_key == "CVE-2020-1747" for f in both)


def test_normalize_path_and_cwe():
    assert normalize_path("/workspaces/abc/src/app/main.py") == "app/main.py"
    assert normalize_path("./.github/workflows/ci.yml") == ".github/workflows/ci.yml"
    assert normalize_path("/k8s/deploy.yaml") == "k8s/deploy.yaml"
    assert normalize_cwe("CWE-89: SQL Injection") == "CWE-89"
    assert normalize_cwe(79) == "CWE-79"
    assert owasp_from_cwe("CWE-918") == "A10:2021-Server-Side Request Forgery"
    assert owasp_for("sast", "CWE-79", ["A03:2021 - Injection"]) == "A03:2021-Injection"
    assert owasp_for("iac", None) == "A05:2021-Security Misconfiguration"
    assert owasp_for("dependency", "CWE-79") == "A06:2021-Vulnerable and Outdated Components"


def test_read_context_is_confined(tmp_path):
    (tmp_path / "a.py").write_text("line1\n  danger()  \n")
    assert read_context(tmp_path, nf(file_path="a.py", line=2)) == "danger()"
    assert read_context(tmp_path, nf(file_path="../../etc/passwd", line=1)) is None
    assert read_context(tmp_path, nf(category=Category.secret, file_path="a.py", line=1)) is None


@dataclass
class F:
    severity: Severity
    category: Category = Category.sast
    status: FindingStatus = FindingStatus.open
    fingerprint: str = ""
    owasp_top10_2021: str | None = None


def test_risk_score_and_grade():
    assert agg.risk_score([]) == 0 and agg.risk_grade(0) == "A"
    many = [F(Severity.CRITICAL)] * 10
    assert agg.risk_score(many) == 86 and agg.risk_grade(86) == "F"
    ignored = [F(Severity.CRITICAL, status=FindingStatus.false_positive)]
    assert agg.risk_score(ignored) == 0


def test_gate_states():
    assert agg.evaluate_gate([]) == Gate.passed
    assert agg.evaluate_gate([F(Severity.HIGH)]) == Gate.warning
    assert agg.evaluate_gate([F(Severity.CRITICAL)]) == Gate.failed
    assert agg.evaluate_gate([F(Severity.LOW, category=Category.secret)]) == Gate.blocked
    assert agg.evaluate_gate([F(Severity.CRITICAL, status=FindingStatus.accepted)]) == Gate.exception
    assert agg.evaluate_gate([F(Severity.HIGH)], fail_on=Severity.HIGH) == Gate.failed


def test_counts_and_trend():
    fs = [
        F(Severity.HIGH, owasp_top10_2021="A03"),
        F(Severity.LOW, category=Category.iac),
        F(Severity.HIGH, status=FindingStatus.fixed),
    ]
    assert agg.severity_counts(fs)["HIGH"] == 1
    assert agg.category_counts(fs)["iac"] == 1
    assert agg.owasp_counts(fs) == {"A03": 1}
    t = agg.compute_trend({"a", "b", "c"}, {"b", "c", "d"})
    assert t.as_dict() == {"new": 1, "resolved": 1, "persistent": 2, "badge": "mixed"}
    assert agg.compute_trend({"a"}, None).as_dict()["badge"] == "worse"
    assert agg.compute_trend({"a"}, {"a", "b"}).as_dict()["badge"] == "better"
    assert agg.compute_trend({"a"}, {"a"}).as_dict()["badge"] == "stable"


def test_parse_base_images():
    text = """
    ARG BASE=python:3.12
    FROM ${BASE} AS one
    FROM --platform=linux/amd64 node:22-alpine AS build
    FROM build AS final
    FROM scratch
    FROM gcr.io/distroless/static:nonroot
    FROM evil;rm -rf
    """
    assert parse_base_images(text) == ["node:22-alpine", "gcr.io/distroless/static:nonroot"]


def test_detect_demo_repo():
    d = detect(DEMO)
    assert {"python", "node", "docker", "terraform", "kubernetes"} <= d.ecosystems
    assert [p.name for p in d.requirements] == ["requirements.txt"]
    assert d.base_images == ["python:3.7"] and d.has_iac
