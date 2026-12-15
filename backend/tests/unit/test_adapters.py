"""Tests des adaptateurs sur sorties d'outils figées (aucun appel réseau, aucun conteneur)."""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest

from app.engine.adapters import ADAPTERS, ParseError, SyftSbom, Target, sbom_summary
from app.engine.adapters.base import load_json, map_severity
from app.engine.adapters.checkov import estimate_severity
from app.engine.workspace import Workspace
from app.models.finding import Category, Severity

FIX = Path(__file__).parent.parent / "fixtures" / "scanners"


def raw(name: str) -> str:
    return (FIX / name).read_text()


def finalize(findings):
    return [f.finalize() for f in findings]


def test_semgrep():
    fs = finalize(ADAPTERS["semgrep"].parse(raw("semgrep.json")))
    assert len(fs) == 8 and all(f.category == Category.sast for f in fs)
    sqli = next(f for f in fs if "formatted-sql-query" in f.rule_id)
    assert sqli.cwe == "CWE-89" and sqli.owasp_top10_2021 == "A03:2021-Injection"
    assert sqli.file_path == "src/app.py" and sqli.line == 18 and sqli.severity == Severity.MEDIUM
    shell = next(f for f in fs if "subprocess-shell-true" in f.rule_id)
    assert shell.severity == Severity.HIGH and shell.cwe == "CWE-78"
    md5 = next(f for f in fs if "md5" in f.rule_id)
    assert md5.owasp_top10_2021 == "A02:2021-Cryptographic Failures"
    assert len({f.fingerprint for f in fs}) == 8


def test_gitleaks_never_keeps_secret():
    fs = finalize(ADAPTERS["gitleaks"].parse(raw("gitleaks.json")))
    assert {f.rule_id for f in fs} == {"generic-api-key", "github-pat"}
    pat = next(f for f in fs if f.rule_id == "github-pat")
    assert pat.severity == Severity.CRITICAL and pat.cwe == "CWE-798"
    assert pat.owasp_top10_2021 == "A07:2021-Identification and Authentication Failures"
    for f in fs:
        blob = f"{f.title}{f.description}{f.context}{f.remediation}"
        assert "ghp_" not in blob and "REDACTED" not in blob


def test_trivy_fs():
    fs = finalize(ADAPTERS["trivy-fs"].parse(raw("trivy_fs.json")))
    assert len(fs) == 13
    pyyaml = next(f for f in fs if f.rule_id == "CVE-2020-1747")
    assert pyyaml.severity == Severity.CRITICAL and pyyaml.package == "pyyaml"
    assert pyyaml.installed_version == "5.3" and pyyaml.fixed_version == "5.3.1"
    assert pyyaml.owasp_top10_2021 == "A06:2021-Vulnerable and Outdated Components"
    assert pyyaml.file_path == "requirements.txt"


def test_trivy_config():
    fs = finalize(ADAPTERS["trivy-config"].parse(raw("trivy_config.json")))
    assert fs and all(f.category == Category.iac for f in fs)
    assert any(f.rule_id.startswith("DS") and "root" in f.title.lower() for f in fs)
    assert all(f.owasp_top10_2021 for f in fs)


def test_trivy_image():
    fs = finalize(ADAPTERS["trivy-image"].parse(raw("trivy_image.json")))
    assert len(fs) == 6 and all(f.category == Category.image for f in fs)
    assert any(f.severity == Severity.CRITICAL and f.package == "zlib1g" for f in fs)
    tar = next(f for f in fs if f.package == "tar")
    assert tar.fixed_version is None and "Aucun correctif" in tar.remediation


def test_checkov_skips_secrets_and_estimates_severity():
    fs = finalize(ADAPTERS["checkov"].parse(raw("checkov.json")))
    assert len(fs) == 20 + 4 + 23  # kubernetes + dockerfile + terraform ; les secrets sont ignorés
    assert all(f.rule_id.startswith("CKV") for f in fs)
    assert any(f.severity == Severity.HIGH for f in fs)
    assert estimate_severity("Container should not be privileged") == Severity.HIGH
    assert estimate_severity("Ensure that HEALTHCHECK instructions have been added") == Severity.LOW


def test_pip_audit():
    fs = finalize(ADAPTERS["pip-audit"].parse(raw("pip_audit.json")))
    assert len(fs) == 59
    flask = next(f for f in fs if f.rule_id == "PYSEC-2018-66")
    assert flask.vuln_key == "CVE-2018-1000656" and flask.package == "flask"
    assert flask.severity == Severity.HIGH


def test_npm_audit():
    fs = finalize(ADAPTERS["npm-audit"].parse(raw("npm_audit.json")))
    assert fs and all(f.file_path == "package-lock.json" for f in fs)
    assert any(f.package == "minimist" and f.severity == Severity.CRITICAL for f in fs)
    assert all(f.rule_id for f in fs)


def test_syft_sbom():
    sbom = SyftSbom().parse(raw("syft_cyclonedx.json"))
    summary = sbom_summary(sbom)
    assert sbom["bomFormat"] == "CycloneDX" and summary["components"] > 5
    with pytest.raises(ParseError):
        SyftSbom().parse('{"not": "cyclonedx"}')


@pytest.mark.parametrize("name", ["semgrep", "gitleaks", "trivy-fs", "checkov", "pip-audit", "npm-audit"])
def test_adapters_handle_empty_and_garbage(name):
    assert ADAPTERS[name].parse("") == []
    with pytest.raises(ParseError):
        ADAPTERS[name].parse("this is not json at all")


def test_unexpected_shapes_rejected():
    with pytest.raises(ParseError):
        ADAPTERS["semgrep"].parse("[]")
    with pytest.raises(ParseError):
        ADAPTERS["gitleaks"].parse("{}")
    with pytest.raises(ParseError):
        ADAPTERS["npm-audit"].parse('{"error": {"summary": "ENOLOCK"}}')


def test_load_json_tolerates_banner():
    assert load_json('WARN something\n{"a": 1}') == {"a": 1}


def test_map_severity():
    assert map_severity("moderate") == Severity.MEDIUM
    assert map_severity(None) == Severity.MEDIUM
    assert map_severity("bogus", Severity.LOW) == Severity.LOW


def test_container_specs_are_hardened(settings, tmp_path):
    ws = Workspace(scan_id=uuid.uuid4(), root=tmp_path)
    for name, adapter in ADAPTERS.items():
        target = (
            Target("/workspaces/x/src/requirements.txt") if name in ("pip-audit", "npm-audit", "trivy-image") else None
        )
        spec = adapter.build(ws, settings, target)
        assert spec.user != "0:0" and spec.read_only_rootfs
        assert all(m.read_only for m in spec.mounts if m.target == "/workspaces"), name
        assert spec.image and ":" in spec.image, name  # image épinglée
    assert ADAPTERS["gitleaks"].build(ws, settings).network == "none"
    assert "--redact" in ADAPTERS["gitleaks"].build(ws, settings).args
    assert "--disable-pip" in ADAPTERS["pip-audit"].build(ws, settings, Target("/r.txt")).args
    assert "--package-lock-only" in ADAPTERS["npm-audit"].build(ws, settings, Target("/d")).args


def test_trivy_db_repositories_have_fallback(settings):
    from app.engine.adapters.trivy import _base_spec

    ws = Workspace(scan_id=uuid.uuid4(), root=Path("/tmp/x"))
    env = _base_spec(settings, ws, "trivy-fs", ["fs", "."]).env
    repos = env["TRIVY_DB_REPOSITORY"].split(",")
    assert repos[0].startswith("mirror.gcr.io/") and any(r.startswith("ghcr.io/aquasecurity/") for r in repos)
    assert "ghcr.io/aquasecurity/trivy-java-db:1" in env["TRIVY_JAVA_DB_REPOSITORY"]
