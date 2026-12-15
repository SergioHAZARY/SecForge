"""Configuration centralisée : tout vient de l'environnement (aucun secret en dur)."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SECFORGE_", env_file=None, extra="ignore")

    env: Literal["dev", "test", "prod"] = "dev"
    app_name: str = "SecForge"
    api_prefix: str = "/api/v1"
    log_level: str = "INFO"

    # Base de données / file de jobs
    database_url: str = "postgresql+asyncpg://secforge:secforge@localhost:5432/secforge"
    redis_url: str = "redis://localhost:6379/0"

    # JWT — la clé DOIT être fournie (>= 32 caractères), jamais de valeur par défaut exploitable.
    jwt_secret: SecretStr = Field(...)
    jwt_algorithm: Literal["HS256", "HS384", "HS512"] = "HS256"
    access_token_ttl_minutes: int = 15
    refresh_token_ttl_days: int = 7
    jwt_issuer: str = "secforge"
    jwt_audience: str = "secforge-api"

    # Comptes
    allow_registration: bool = True
    bootstrap_admin_email: str | None = None
    bootstrap_admin_password: SecretStr | None = None
    password_min_length: int = 12

    # Rate limiting (stockage "memory://" en test, Redis sinon)
    rate_limit_storage: str | None = None
    rate_limit_login: str = "10/minute"
    rate_limit_register: str = "5/hour"
    rate_limit_scan: str = "30/hour"
    rate_limit_default: str = "300/minute"

    cors_origins: list[str] = ["http://localhost:5173", "http://localhost:8080"]

    # Moteur de scan
    runner: Literal["docker", "kubernetes", "fake"] = "docker"
    inline_jobs: bool = False  # exécute les scans dans le processus API (tests/démo), sinon file arq
    docker_host: str | None = None  # ex. tcp://docker-proxy:2375 (proxy de socket filtrant)
    workspace_root: str = "/workspaces"
    workspace_volume: str = "secforge-workspaces"
    # "volume" (compose/K8s) ou "bind" (scan local d'un dossier : make scan-self, e2e)
    workspace_mount_type: Literal["volume", "bind"] = "volume"
    scanner_network: str = "secforge-scanners"
    trivy_cache_volume: str = "secforge-trivy-cache"
    scan_timeout_seconds: int = 900
    max_parallel_scanners: int = 4
    max_repo_size_mb: int = 500
    allowed_git_schemes: list[str] = ["https", "git"]
    allowed_git_hosts: list[str] = []  # vide = tout hôte public
    semgrep_config: str = "auto"
    enable_image_build: bool = False
    k8s_namespace: str = "secforge-scanners"
    k8s_workspace_pvc: str = "secforge-workspaces"

    # Images des scanners (épinglées, surchargeables)
    image_git: str = "alpine/git:v2.47.2"
    image_semgrep: str = "semgrep/semgrep:1.189.0"
    image_gitleaks: str = "zricethezav/gitleaks:v8.30.1"
    image_trivy: str = "aquasec/trivy:0.76.2"
    image_checkov: str = "bridgecrew/checkov:3.4.15"
    image_syft: str = "anchore/syft:v1.57.2"
    image_pip_audit: str = "ghcr.io/sergiohazary/secforge-pip-audit:2.9.0"
    image_npm: str = "node:22.16.0-alpine3.22"

    # Observabilité
    metrics_token: SecretStr | None = None

    @field_validator("jwt_secret")
    @classmethod
    def _strong_secret(cls, v: SecretStr) -> SecretStr:
        if len(v.get_secret_value()) < 32:
            raise ValueError("SECFORGE_JWT_SECRET doit contenir au moins 32 caractères")
        return v

    @property
    def limiter_storage(self) -> str:
        if self.rate_limit_storage:
            return self.rate_limit_storage
        return "memory://" if self.env == "test" else self.redis_url.replace("redis://", "redis://", 1)


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
