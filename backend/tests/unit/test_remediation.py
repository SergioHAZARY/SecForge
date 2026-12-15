"""Correction automatique : planification, correcteurs, programme exécuteur (sans réseau)."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import yaml

from app.remediation import fixers
from app.remediation.planner import FixKind, first_version, fix_kind, plan_item
from app.remediation.run import GitHubRepo, RemediationError, apply_fixes, pr_body, remediate, resolve_action_sha

SHA = "a" * 40
GHA_RULE = "yaml.github-actions.security.github-actions-mutable-action-tag." + "github-actions-mutable-action-tag"
SHA2 = "b" * 40


def finding(**kw):
    base = {
        "id": "f1",
        "category": "sast",
        "rule_id": "",
        "file_path": None,
        "line": None,
        "package": None,
        "installed_version": None,
        "fixed_version": None,
        "title": "t",
    }
    base.update(kw)
    return SimpleNamespace(**base)


# --- planification ----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kw", "expected"),
    [
        ({"category": "dependency", "file_path": "web/package-lock.json"}, FixKind.npm_audit_fix),
        (
            {
                "category": "dependency",
                "file_path": "requirements-dev.txt",
                "package": "flask",
                "fixed_version": "2.2.5, 3.0.1",
            },
            FixKind.pip_pin,
        ),
        ({"category": "dependency", "file_path": "requirements.txt", "package": "flask", "fixed_version": None}, None),
        (
            {
                "rule_id": GHA_RULE,
                "file_path": ".github/workflows/ci.yml",
            },
            FixKind.gha_pin,
        ),
        ({"rule_id": "x.github-actions-mutable-action-tag", "file_path": "docs/ci.yml"}, None),
        (
            {
                "rule_id": "package_managers.dependabot.dependabot-missing-cooldown.dependabot-missing-cooldown",
                "file_path": ".github/dependabot.yml",
            },
            FixKind.dependabot_cooldown,
        ),
        ({"category": "secret", "file_path": "app.py"}, None),
        ({"category": "image", "file_path": "Dockerfile"}, None),
    ],
)
def test_fix_kind(kw, expected):
    assert fix_kind(finding(**kw)) == expected


def test_plan_item_and_first_version():
    item = plan_item(
        finding(category="dependency", file_path="requirements.txt", package="pyyaml", fixed_version=">=5.4")
    )
    assert item["kind"] == "pip_pin" and item["fixed_version"] == "5.4" and item["finding_id"] == "f1"
    assert plan_item(finding()) is None
    assert first_version("") is None and first_version("rm -rf /") is None and first_version("v1.2.3") == "1.2.3"


# --- correcteurs -----------------------------------------------------------------------------------------


def item(kind, path, line=None, **kw):
    return {"finding_id": f"{kind}-{line}", "kind": kind, "file_path": path, "line": line, **kw}


def test_pin_actions(tmp_path):
    wf = tmp_path / ".github/workflows/ci.yml"
    wf.parent.mkdir(parents=True)
    wf.write_text(
        "jobs:\n  b:\n    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "      - uses: 'github/codeql-action/upload-sarif@v3' # sarif\n"
        f"      - uses: actions/setup-node@{SHA}\n"
        "      - run: echo hi\n"
        "      - uses: unknown/action@v9\n"
    )
    refs = {("actions/checkout", "v4"): SHA2, ("github/codeql-action", "v3"): SHA}
    out = fixers.Outcome()
    fixers.pin_actions(
        tmp_path,
        [item("gha_pin", ".github/workflows/ci.yml", n) for n in (4, 5, 6, 7, 8, 99)],
        lambda slug, ref: refs.get((slug, ref)),
        out,
    )
    text = wf.read_text()
    assert f"- uses: actions/checkout@{SHA2} # v4\n" in text
    assert f"- uses: 'github/codeql-action/upload-sarif@{SHA}' # v3\n" in text
    assert len(out.applied) == 2
    reasons = {s["finding_id"]: s["reason"] for s in out.skipped}
    assert reasons["gha_pin-6"] == "déjà épinglé" and "introuvable" in reasons["gha_pin-8"]
    assert "uses" in reasons["gha_pin-7"] and reasons["gha_pin-99"] == "ligne introuvable"
    yaml.safe_load(text)


def test_dependabot_cooldown(tmp_path):
    f = tmp_path / ".github/dependabot.yml"
    f.parent.mkdir(parents=True)
    f.write_text(
        "version: 2\nupdates:\n"
        "  - package-ecosystem: npm\n    directory: /\n    schedule:\n      interval: weekly\n"
        "  - package-ecosystem: github-actions\n    directory: /\n    schedule:\n      interval: weekly\n"
    )
    items = [item("dependabot_cooldown", ".github/dependabot.yml", n) for n in (3, 7, 1)]
    out = fixers.Outcome()
    fixers.add_dependabot_cooldown(tmp_path, items, out)
    doc = yaml.safe_load(f.read_text())
    assert all(u["cooldown"] == {"default-days": 7} for u in doc["updates"])
    assert len(out.applied) == 2 and len(out.skipped) == 1
    again = fixers.Outcome()  # 2e passage : la 2e entrée est descendue de 2 lignes (7 -> 9)
    fixers.add_dependabot_cooldown(
        tmp_path, [item("dependabot_cooldown", ".github/dependabot.yml", n) for n in (3, 9)], again
    )
    assert not again.applied and {s["reason"] for s in again.skipped} == {"cooldown déjà présent"}


def test_pin_requirements(tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text("Flask==0.12.2  # web\nPyYAML[ext]==5.3 ; python_version>'3'\nrequests>=2\n")
    out = fixers.Outcome()
    fixers.pin_requirements(
        tmp_path,
        [
            item("pip_pin", "requirements.txt", package="flask", fixed_version="2.2.5"),
            item("pip_pin", "requirements.txt", package="pyyaml", fixed_version="5.4"),
            item("pip_pin", "requirements.txt", package="requests", fixed_version="2.32.0"),
            item("pip_pin", "missing.txt", package="x", fixed_version="1"),
        ],
        out,
    )
    assert req.read_text() == "Flask==2.2.5  # web\nPyYAML[ext]==5.4 ; python_version>'3'\nrequests>=2\n"
    assert len(out.applied) == 2 and len(out.skipped) == 2


def test_npm_audit_fix(tmp_path):
    app = tmp_path / "web"
    app.mkdir()
    (app / "package.json").write_text("{}")
    (app / "package-lock.json").write_text('{"v": 1}')

    def npm(folder: Path):
        (folder / "package-lock.json").write_text('{"v": 2}')
        return 1, "fixed 3 of 5"

    out = fixers.Outcome()
    fixers.npm_audit_fix(tmp_path, [item("npm_audit_fix", "web/package-lock.json", 1)], npm, out)
    assert len(out.applied) == 1
    out = fixers.Outcome()
    fixers.npm_audit_fix(tmp_path, [item("npm_audit_fix", "web/package-lock.json", 1)], lambda f: (1, ""), out)
    assert "majeure" in out.skipped[0]["reason"]
    out = fixers.Outcome()
    fixers.npm_audit_fix(tmp_path, [item("npm_audit_fix", "web/package-lock.json", 1)], lambda f: (254, "boom"), out)
    assert "échoué" in out.skipped[0]["reason"]
    out = fixers.Outcome()
    fixers.npm_audit_fix(tmp_path, [item("npm_audit_fix", "nope/package-lock.json", 1)], npm, out)
    assert out.skipped[0]["reason"] == "package.json introuvable"


def test_safe_path_blocks_escapes(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "ok.txt").write_text("x")
    os.symlink("/etc", repo / "evil")
    assert fixers.safe_path(repo, "ok.txt") == (repo / "ok.txt").resolve()
    for bad in ("../x", "/etc/passwd", "evil/passwd", "", None):
        assert fixers.safe_path(repo, bad) is None


# --- programme exécuteur -----------------------------------------------------------------------------------


def git(cwd: Path, *args: str) -> None:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@t",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@t",
    }
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, env=env)


class FakeRepo(GitHubRepo):
    """Dépôt « GitHub » simulé : clone = copie d'un dépôt local, push et PR enregistrés."""

    def __init__(self, url: str, token: str, source: Path):
        super().__init__(url, token, http=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(500))))
        self.source = source
        self.pushed: list[str] = []
        self.prs: list[dict] = []

    def default_branch(self) -> str:
        return "main"

    def clone(self, branch: str, dest: Path) -> None:
        subprocess.run(["git", "clone", "-q", "--branch", branch, str(self.source), str(dest)], check=True)

    def push(self, workdir: Path, branch: str) -> None:
        self.pushed.append(branch)

    def open_pr(self, branch: str, base: str, title: str, body: str) -> str:
        self.prs.append({"branch": branch, "base": base, "title": title, "body": body})
        return "https://github.com/acme/app/pull/7"


@pytest.fixture
def source_repo(tmp_path):
    src = tmp_path / "src"
    (src / ".github/workflows").mkdir(parents=True)
    (src / ".github/workflows/ci.yml").write_text("jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n")
    (src / "requirements.txt").write_text("flask==0.12.2\n")
    git(src, "init", "-q", "-b", "main")
    git(src, "add", "-A")
    git(src, "commit", "-q", "-m", "init")
    return src


def claim(items):
    return {
        "id": "12345678-0000-0000-0000-000000000000",
        "repo_url": "https://github.com/acme/app",
        "items": items,
        "scan_url": "https://ui.example/scans/1",
    }


ITEMS = [
    item("gha_pin", ".github/workflows/ci.yml", 4),
    item("pip_pin", "requirements.txt", 1, package="flask", fixed_version="2.2.5"),
]


def test_remediate_opens_pull_request(tmp_path, source_repo, monkeypatch):
    monkeypatch.setattr("app.remediation.run.validate_repo_url", lambda u: u)
    repos = []

    def factory(url, token):
        repos.append(FakeRepo(url, token, source_repo))
        return repos[-1]

    report = remediate(claim(ITEMS), "tok", tmp_path / "w", factory, resolve=lambda s, r: SHA, npm=lambda f: (0, ""))
    assert report["status"] == "completed" and report["branch"] == "secforge/fix-12345678"
    assert report["pr_url"].endswith("/pull/7") and len(report["summary"]["applied"]) == 2
    repo = repos[0]
    assert repo.pushed == ["secforge/fix-12345678"]
    assert "Appliqués" in repo.prs[0]["body"] and "https://ui.example/scans/1" in repo.prs[0]["body"]
    log = subprocess.run(
        ["git", "log", "-1", "--format=%an %s"], cwd=tmp_path / "w/repo", capture_output=True, text=True
    )
    assert log.stdout.startswith("SecForge fix(security): 2 correction(s)")


def test_remediate_no_changes_and_failures(tmp_path, source_repo, monkeypatch):
    monkeypatch.setattr("app.remediation.run.validate_repo_url", lambda u: u)
    report = remediate(
        claim([item("gha_pin", ".github/workflows/ci.yml", 4)]),
        "tok",
        tmp_path / "a",
        lambda u, t: FakeRepo(u, t, source_repo),
        resolve=lambda s, r: None,
        npm=lambda f: (0, ""),
    )
    assert report["status"] == "no_changes" and report["summary"]["skipped"]

    class Broken(FakeRepo):
        def default_branch(self):
            raise RemediationError(self.scrub("refus pour le jeton super-secret-token"))

    report = remediate(claim(ITEMS), "super-secret-token", tmp_path / "b", lambda u, t: Broken(u, t, source_repo))
    assert report["status"] == "failed" and "super-secret-token" not in report["error"] and "***" in report["error"]

    monkeypatch.setattr("app.remediation.run.validate_repo_url", lambda u: (_ for _ in ()).throw(ValueError("ssrf")))
    report = remediate(claim(ITEMS), "tok", tmp_path / "c", lambda u, t: FakeRepo(u, t, source_repo))
    assert report["status"] == "failed" and "ssrf" in report["error"]


def test_github_repo_api_and_scrub():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, str(request.url), request.headers["authorization"]))
        if request.method == "GET":
            return httpx.Response(200, json={"default_branch": "develop"})
        return httpx.Response(201, json={"html_url": "https://github.com/acme/app/pull/3"})

    repo = GitHubRepo(
        "https://github.com/acme/app.git", "tok-123", http=httpx.Client(transport=httpx.MockTransport(handler))
    )
    assert repo.slug == "acme/app" and repo.default_branch() == "develop"
    assert repo.open_pr("b", "develop", "t", "x").endswith("/pull/3")
    assert calls[0][1] == "https://api.github.com/repos/acme/app" and calls[0][2] == "Bearer tok-123"
    encoded = repo._git_auth[1].split("basic ")[1]
    assert repo.scrub(f"tok-123 {encoded}") == "*** ***"

    failing = GitHubRepo("https://github.com/acme/app", "tok-123", runner=lambda *a, **k: (128, "fatal tok-123"))
    with pytest.raises(RemediationError) as exc:
        failing.git(["status"])
    assert "tok-123" not in str(exc.value)

    bad = GitHubRepo(
        "https://github.com/acme/app",
        "t",
        http=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404))),
    )
    with pytest.raises(RemediationError):
        bad.default_branch()
    with pytest.raises(RemediationError):
        bad.open_pr("b", "main", "t", "x")
    for url in ("https://gitlab.com/a/b", "http://github.com/a/b", "https://github.com/a"):
        with pytest.raises(RemediationError):
            GitHubRepo(url, "t")


def test_resolve_action_sha_prefers_peeled_commit():
    out = f"{SHA}\trefs/tags/v4\n{SHA2}\trefs/tags/v4^{{}}\n"
    assert resolve_action_sha("actions/checkout", "v4", runner=lambda a, c: (0, out)) == SHA2
    assert resolve_action_sha("actions/checkout", "main", runner=lambda a, c: (0, f"{SHA}\trefs/heads/main\n")) == SHA
    assert resolve_action_sha("actions/checkout", "v4", runner=lambda a, c: (2, "")) is None
    assert resolve_action_sha("evil; rm", "v4") is None


def test_apply_fixes_unknown_kind_and_body(tmp_path):
    out = apply_fixes(tmp_path, [item("teleport", "x", 1)], lambda s, r: None, lambda f: (0, ""))
    assert out.skipped[0]["reason"] == "type de correctif inconnu"
    body = pr_body(out, None)
    assert "Non appliqués" in body and "fusionne jamais" in body
