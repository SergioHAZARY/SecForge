"""Validation stricte des URL de dépôts Git (anti-SSRF, anti-injection d'options).

Règles :
- schémas autorisés : https et git (configurable) — jamais file://, ssh, ext::, chemins locaux ;
- pas d'identifiants dans l'URL, pas de caractères de contrôle, pas d'URL commençant par « - » ;
- l'hôte doit être un nom DNS (pas d'IP littérale) résolvant UNIQUEMENT vers des adresses publiques ;
- liste blanche d'hôtes optionnelle ;
- la résolution validée est épinglée pour le clone (http.curloptResolve) afin d'empêcher le DNS rebinding.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from app.core.config import get_settings

Resolver = Callable[[str, int], list[str]]

_HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
_PATH_RE = re.compile(r"^/[A-Za-z0-9._~%/+@-]*$")
_REF_RE = re.compile(r"^(?!-)(?!.*\.\.)(?!.*//)[A-Za-z0-9._/+-]{1,200}(?<!\.lock)(?<!/)$")
_SHA_RE = re.compile(r"^[0-9a-f]{7,64}$")
DEFAULT_PORTS = {"https": 443, "git": 9418}


class InvalidRepoUrl(ValueError):
    """URL refusée ; `reason` est une clé courte traduisible."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class ValidatedRepo:
    url: str  # URL normalisée (sans fragment, sans query, sans slash final)
    scheme: str
    host: str
    port: int
    resolved_ips: tuple[str, ...]

    @property
    def display_name(self) -> str:
        path = urlsplit(self.url).path.strip("/")
        return path.removesuffix(".git") or self.host


def system_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    return sorted({str(info[4][0]) for info in infos})


def is_public_ip(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return bool(addr.is_global) and not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def validate_repo_url(raw: str, resolver: Resolver | None = None) -> ValidatedRepo:
    settings = get_settings()
    resolver = resolver or system_resolver
    if not isinstance(raw, str):
        raise InvalidRepoUrl("not_a_string")
    url = raw.strip()
    if not url or len(url) > 512:
        raise InvalidRepoUrl("length")
    if url.startswith("-") or any(ord(c) < 0x21 or ord(c) == 0x7F for c in url):
        raise InvalidRepoUrl("forbidden_characters")
    if "::" in url.split("/", 1)[0]:
        raise InvalidRepoUrl("transport_helper")  # ex. ext::sh -c ...
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in settings.allowed_git_schemes:
        raise InvalidRepoUrl("scheme")
    if parts.username or parts.password or "@" in parts.netloc:
        raise InvalidRepoUrl("credentials_in_url")
    if parts.query or parts.fragment:
        raise InvalidRepoUrl("query_or_fragment")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise InvalidRepoUrl("host")
    if _is_ip_literal(host):
        raise InvalidRepoUrl("ip_literal")
    if not _HOST_RE.match(host) or host.endswith((".local", ".internal", ".localhost", ".lan", ".home.arpa")):
        raise InvalidRepoUrl("host")
    if settings.allowed_git_hosts and host not in {h.lower() for h in settings.allowed_git_hosts}:
        raise InvalidRepoUrl("host_not_allowed")
    try:
        port = parts.port or DEFAULT_PORTS[scheme]
    except ValueError as exc:
        raise InvalidRepoUrl("port") from exc
    if port != DEFAULT_PORTS[scheme]:
        raise InvalidRepoUrl("port")
    path = parts.path.rstrip("/")
    if not path or path.count("/") < 1 or not _PATH_RE.match(path) or "/../" in f"{path}/" or "/./" in f"{path}/":
        raise InvalidRepoUrl("path")
    try:
        ips = resolver(host, port)
    except OSError as exc:
        raise InvalidRepoUrl("dns") from exc
    if not ips:
        raise InvalidRepoUrl("dns")
    if not all(is_public_ip(ip) for ip in ips):
        raise InvalidRepoUrl("private_address")
    netloc = host if parts.port is None else f"{host}:{port}"
    normalized = urlunsplit((scheme, netloc, path, "", ""))
    return ValidatedRepo(url=normalized, scheme=scheme, host=host, port=port, resolved_ips=tuple(ips))


def validate_ref(ref: str | None) -> str | None:
    """Branche, tag ou SHA de commit — jamais d'option Git (« --upload-pack=... »)."""
    if ref is None or ref == "":
        return None
    ref = ref.strip()
    if _SHA_RE.match(ref) or _REF_RE.match(ref):
        return ref
    raise InvalidRepoUrl("ref")


def is_commit_sha(ref: str | None) -> bool:
    return bool(ref and _SHA_RE.match(ref) and len(ref) == 40)
