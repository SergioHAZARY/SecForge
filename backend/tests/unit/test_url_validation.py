from __future__ import annotations

import pytest

from app.engine.url_validation import InvalidRepoUrl, is_public_ip, validate_ref, validate_repo_url
from app.engine.workspace import git_clone_args


def public(_host: str, _port: int) -> list[str]:
    return ["140.82.121.4"]


def resolver_for(*ips: str):
    return lambda _h, _p: list(ips)


def test_valid_https_url_is_normalized():
    r = validate_repo_url("https://GitHub.com/OWASP/NodeGoat.git/", resolver=public)
    assert r.url == "https://github.com/OWASP/NodeGoat.git"
    assert r.host == "github.com" and r.port == 443 and r.resolved_ips == ("140.82.121.4",)
    assert r.display_name == "OWASP/NodeGoat"


def test_git_scheme_allowed():
    assert validate_repo_url("git://example.com/org/repo.git", resolver=public).port == 9418


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("file:///etc/passwd", "scheme"),
        ("ssh://git@github.com/a/b.git", "scheme"),
        ("git@github.com:a/b.git", "scheme"),
        ("http://github.com/a/b.git", "scheme"),
        ("ext::sh -c touch% /tmp/pwned", "forbidden_characters"),
        ("ext::sh", "transport_helper"),
        ("-uhttps://evil.com/a", "forbidden_characters"),
        ("--upload-pack=touch /tmp/x", "forbidden_characters"),
        ("https://user:pass@github.com/a/b.git", "credentials_in_url"),
        ("https://token@github.com/a/b.git", "credentials_in_url"),
        ("https://127.0.0.1/a/b.git", "ip_literal"),
        ("https://[::1]/a/b.git", "ip_literal"),
        ("https://169.254.169.254/latest/meta-data", "ip_literal"),
        ("https://localhost/a/b.git", "host"),
        ("https://gitlab.internal/a/b.git", "host"),
        ("https://github.com:8443/a/b.git", "port"),
        ("https://github.com/a/b.git?x=1", "query_or_fragment"),
        ("https://github.com/", "path"),
        ("https://github.com/a/../../b", "path"),
        ("https://github.com/a/b\n.git", "forbidden_characters"),
        ("", "length"),
        ("https://github.com/" + "a" * 600, "length"),
    ],
)
def test_rejected_urls(url: str, reason: str):
    with pytest.raises(InvalidRepoUrl) as exc:
        validate_repo_url(url, resolver=public)
    assert exc.value.reason == reason


@pytest.mark.parametrize(
    "ip",
    [
        "10.0.0.5",
        "192.168.1.10",
        "172.16.3.4",
        "127.0.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
        "fd00::1",
        "::ffff:10.0.0.1",
        "0.0.0.0",
    ],
)
def test_dns_resolving_to_private_address_is_rejected(ip: str):
    with pytest.raises(InvalidRepoUrl) as exc:
        validate_repo_url("https://evil-rebind.example.com/a/b.git", resolver=resolver_for(ip))
    assert exc.value.reason == "private_address"


def test_mixed_public_private_resolution_rejected():
    with pytest.raises(InvalidRepoUrl):
        validate_repo_url("https://mixed.example.com/a/b", resolver=resolver_for("140.82.121.4", "10.1.1.1"))


def test_dns_failure():
    def boom(_h, _p):
        raise OSError("nxdomain")

    with pytest.raises(InvalidRepoUrl) as exc:
        validate_repo_url("https://nope.example.com/a/b", resolver=boom)
    assert exc.value.reason == "dns"


def test_allowlist(monkeypatch, settings):
    monkeypatch.setattr(settings, "allowed_git_hosts", ["github.com"])
    validate_repo_url("https://github.com/a/b", resolver=public)
    with pytest.raises(InvalidRepoUrl) as exc:
        validate_repo_url("https://gitlab.com/a/b", resolver=public)
    assert exc.value.reason == "host_not_allowed"


def test_is_public_ip():
    assert is_public_ip("8.8.8.8")
    assert not is_public_ip("10.0.0.1")
    assert not is_public_ip("::ffff:192.168.0.1")


@pytest.mark.parametrize("ref", ["main", "release/1.2", "v1.0.0", "a" * 40, "feature_x-1"])
def test_valid_refs(ref):
    assert validate_ref(ref) == ref


@pytest.mark.parametrize("ref", ["--upload-pack=x", "-b", "a..b", "x.lock", "a//b", "bad ref", "a;rm"])
def test_invalid_refs(ref):
    with pytest.raises(InvalidRepoUrl):
        validate_ref(ref)


def test_clone_args_are_hardened():
    repo = validate_repo_url("https://github.com/a/b.git", resolver=public)
    args = git_clone_args(repo, "main", "/workspaces/x/src")
    joined = " ".join(args)
    assert "protocol.allow=never" in joined and "protocol.https.allow=always" in joined
    assert "core.hooksPath=/dev/null" in joined and "http.followRedirects=false" in joined
    assert "http.curloptResolve=github.com:443:140.82.121.4" in joined
    assert args[args.index("--") + 1] == repo.url  # l'URL suit « -- » : jamais interprétée comme option
    assert "--depth" in args and "--branch" in args
