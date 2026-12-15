"""Client HTTP de l'API SecForge (jetons persistés en 0600, rafraîchissement automatique)."""

from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

DEFAULT_URL = "http://localhost:8080"


class ApiError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class AuthError(ApiError):
    pass


def config_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "secforge"


@dataclass
class Credentials:
    url: str
    access_token: str = ""
    refresh_token: str = ""

    @staticmethod
    def path() -> Path:
        return config_dir() / "credentials.json"

    @classmethod
    def load(cls) -> Credentials | None:
        p = cls.path()
        if not p.exists():
            return None
        data = json.loads(p.read_text())
        return cls(
            url=data["url"], access_token=data.get("access_token", ""), refresh_token=data.get("refresh_token", "")
        )

    def save(self) -> None:
        p = self.path()
        p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # Création atomique avec permissions restreintes : les jetons ne sont lisibles que par l'utilisateur.
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, "w") as fh:
            json.dump({"url": self.url, "access_token": self.access_token, "refresh_token": self.refresh_token}, fh)
        os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)

    @classmethod
    def clear(cls) -> None:
        cls.path().unlink(missing_ok=True)


def normalize_url(url: str) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ApiError(0, f"URL invalide : {url}")
    if parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
        raise ApiError(0, "HTTPS obligatoire hors localhost (les jetons ne doivent pas circuler en clair)")
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"


class SecForgeClient:
    def __init__(self, creds: Credentials, transport: httpx.BaseTransport | None = None, lang: str = "fr"):
        self.creds = creds
        self.http = httpx.Client(
            base_url=f"{normalize_url(creds.url)}/api/v1",
            timeout=60.0,
            transport=transport,
            headers={"Accept-Language": lang, "User-Agent": "secforge-cli/1.0.0"},
        )

    # --- authentification ---
    def login(self, email: str, password: str) -> None:
        r = self.http.post("/auth/login", json={"email": email, "password": password})
        if r.status_code != 200:
            raise AuthError(r.status_code, _detail(r))
        data = r.json()
        self.creds.access_token, self.creds.refresh_token = data["access_token"], data["refresh_token"]

    def _refresh(self) -> bool:
        if not self.creds.refresh_token:
            return False
        r = self.http.post("/auth/refresh", json={"refresh_token": self.creds.refresh_token})
        if r.status_code != 200:
            return False
        data = r.json()
        self.creds.access_token, self.creds.refresh_token = data["access_token"], data["refresh_token"]
        if Credentials.path().exists():
            self.creds.save()
        return True

    def request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        def send() -> httpx.Response:
            headers = {"Authorization": f"Bearer {self.creds.access_token}"} if self.creds.access_token else {}
            return self.http.request(method, path, headers=headers, **kwargs)

        r = send()
        if r.status_code == 401 and self._refresh():
            r = send()
        if r.status_code == 401:
            raise AuthError(401, _detail(r))
        if r.status_code >= 400:
            raise ApiError(r.status_code, _detail(r))
        return r

    def logout(self) -> None:
        if self.creds.refresh_token:
            try:
                self.request("POST", "/auth/logout", json={"refresh_token": self.creds.refresh_token})
            except ApiError:
                pass

    # --- ressources ---
    def me(self) -> dict[str, Any]:
        return self.request("GET", "/auth/me").json()

    def submit_scan(self, repo_url: str, ref: str | None) -> dict[str, Any]:
        return self.request("POST", "/scans", json={"repo_url": repo_url, "ref": ref}).json()

    def scan(self, scan_id: str) -> dict[str, Any]:
        return self.request("GET", f"/scans/{scan_id}").json()

    def findings(self, scan_id: str, **params: Any) -> dict[str, Any]:
        return self.request("GET", f"/scans/{scan_id}/findings", params=params).json()

    def report(self, scan_id: str, fmt: str) -> bytes:
        return self.request("GET", f"/scans/{scan_id}/report", params={"format": fmt}).content

    def sbom(self, scan_id: str) -> bytes:
        return self.request("GET", f"/scans/{scan_id}/sbom").content

    def ingest(self, content: str, fmt: str, host: str) -> dict[str, Any]:
        return self.request("POST", "/soc/ingest", json={"content": content, "format": fmt, "host": host}).json()


def _detail(r: httpx.Response) -> str:
    try:
        body = r.json()
    except ValueError:
        return f"HTTP {r.status_code}"
    detail = body.get("detail") if isinstance(body, dict) else None
    if isinstance(detail, str):
        return detail
    if isinstance(detail, list) and detail:
        return str(detail[0].get("msg", detail[0]))
    return f"HTTP {r.status_code}"
