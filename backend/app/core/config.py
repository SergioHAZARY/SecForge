"""Configuration centralisée : tout vient de l'environnement (aucun secret en dur)."""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def normalize_database_url(url: str) -> str:
    """`postgresql://` / `postgres://` -> `postgresql+asyncpg://` (seul pilote embarqué dans l'image)."""
    for prefix in ("postgresql://", "postgres://"):
        if url.startswith(prefix):
            return "postgresql+asyncpg://" + url[len(prefix) :]
    return url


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
    # Si non vide, seules ces adresses peuvent s'inscrire (instance personnelle exposée sur Internet).
    registration_allowed_emails: list[str] = []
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
    # Dépôts OCI des bases Trivy, essayés dans l'ordre (le miroir Google limite parfois les téléchargements).
    trivy_db_repositories: list[str] = ["mirror.gcr.io/aquasec/trivy-db:2", "ghcr.io/aquasecurity/trivy-db:2"]
    trivy_java_db_repositories: list[str] = [
        "mirror.gcr.io/aquasec/trivy-java-db:1",
        "ghcr.io/aquasecurity/trivy-java-db:1",
    ]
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
    image_pip_audit: str = "sergiorb2026/secforge-pip-audit:2.9.0"
    image_npm: str = "node:22.16.0-alpine3.22"

    # Exécution des scans : « queue » (worker arq + Docker, auto-hébergé) ou « github » (GitHub Actions,
    # pour les hébergements sans Docker comme Vercel). En mode github, le workflow scan-executor.yml
    # récupère les scans en file et renvoie les résultats, authentifié par un jeton OIDC signé par GitHub.
    executor: Literal["queue", "github"] = "queue"
    executor_repository: str = "SergioHAZARY/SecForge"
    executor_workflow: str = "scan-executor.yml"
    executor_ref: str = "main"
    executor_oidc_audience: str = "secforge-executor"
    executor_oidc_issuer: str = "https://token.actions.githubusercontent.com"
    # Jeton GitHub (fine-grained, « Actions: read and write » sur executor_repository) : optionnel,
    # déclenche le workflow immédiatement ; sans lui, le cron du workflow prend le relais (≤ 5-10 min).
    github_dispatch_token: SecretStr | None = None
    # Lecture des dépôts GitHub privés au clone (exécuteur GitHub Actions uniquement ; jamais côté API).
    # Envoyé en en-tête HTTP au seul hôte github.com, jamais écrit sur disque ni dans l'URL.
    github_clone_token: SecretStr | None = None
    executor_stale_minutes: int = 45

    # Applique les migrations Alembic au démarrage (hébergements sans étape de migration séparée).
    migrate_on_startup: bool = False

    # Base derrière un pooler en mode transaction (Supabase Supavisor :6543, PgBouncer, Neon pooled) :
    # pas de cache de requêtes préparées, pas de pool côté client (adapté au serverless).
    database_pgbouncer: bool = False
    # En-tête fixé par une plateforme de confiance contenant l'IP cliente (ex. « x-real-ip » sur Vercel).
    client_ip_header: str | None = None

    # Observabilité
    metrics_token: SecretStr | None = None

    @field_validator("jwt_secret")
    @classmethod
    def _strong_secret(cls, v: SecretStr) -> SecretStr:
        if len(v.get_secret_value()) < 32:
            raise ValueError("SECFORGE_JWT_SECRET doit contenir au moins 32 caractères")
        return v

    @field_validator("database_url")
    @classmethod
    def _asyncpg_driver(cls, v: str) -> str:
        """Accepte l'URL telle que fournie par Supabase/Neon (postgresql://…) : pilote asyncpg imposé."""
        return normalize_database_url(v)

    @field_validator("executor_repository")
    @classmethod
    def _repo_format(cls, v: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", v):
            raise ValueError("SECFORGE_EXECUTOR_REPOSITORY doit être de la forme owner/repo")
        return v

    @property
    def limiter_storage(self) -> str:
        if self.rate_limit_storage:
            return self.rate_limit_storage
        return "memory://" if self.env == "test" else self.redis_url.replace("redis://", "redis://", 1)


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
