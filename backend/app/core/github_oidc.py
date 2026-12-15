"""Vérification des jetons OIDC émis par GitHub Actions.

L'exécuteur de scans (workflow `scan-executor.yml`) s'authentifie auprès de l'API avec un jeton OIDC signé
par GitHub (RS256, clés publiées sur le JWKS de GitHub). Aucun secret partagé n'est nécessaire : l'API
n'accepte que les jetons émis pour SON audience, depuis LE dépôt et LE workflow configurés, sur la branche
configurée. Un fork ou un autre workflow du même dépôt est donc refusé.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Protocol

import jwt

from app.core.config import Settings, get_settings

ALLOWED_EVENTS = {"workflow_dispatch", "schedule"}


class OIDCError(Exception):
    """Jeton absent, mal signé, expiré ou émis pour un autre dépôt/workflow."""


class KeyResolver(Protocol):
    def get_signing_key_from_jwt(self, token: str) -> Any: ...


@dataclass(frozen=True)
class ExecutorIdentity:
    repository: str
    workflow_ref: str
    run_id: str
    event: str


class GitHubOIDCVerifier:
    def __init__(self, settings: Settings, resolver: KeyResolver | None = None) -> None:
        self.settings = settings
        self.resolver = resolver or jwt.PyJWKClient(
            f"{settings.executor_oidc_issuer}/.well-known/jwks", cache_keys=True, lifespan=3600, timeout=10
        )

    @property
    def expected_workflow_ref(self) -> str:
        s = self.settings
        return f"{s.executor_repository}/.github/workflows/{s.executor_workflow}@refs/heads/{s.executor_ref}".lower()

    def verify_sync(self, token: str) -> ExecutorIdentity:
        s = self.settings
        try:
            key = self.resolver.get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                key.key,
                algorithms=["RS256"],
                audience=s.executor_oidc_audience,
                issuer=s.executor_oidc_issuer,
                leeway=30,
                options={"require": ["exp", "iat", "iss", "aud", "repository", "job_workflow_ref"]},
            )
        except (jwt.PyJWTError, KeyError, ValueError) as exc:
            raise OIDCError(f"invalid token: {type(exc).__name__}") from exc
        repository = str(claims.get("repository", ""))
        workflow_ref = str(claims.get("job_workflow_ref", ""))
        event = str(claims.get("event_name", ""))
        if repository.lower() != s.executor_repository.lower():
            raise OIDCError("unexpected repository")
        if workflow_ref.lower() != self.expected_workflow_ref:
            raise OIDCError("unexpected workflow")
        if str(claims.get("ref", "")).lower() != f"refs/heads/{s.executor_ref}".lower():
            raise OIDCError("unexpected ref")
        if event not in ALLOWED_EVENTS:
            raise OIDCError("unexpected event")
        return ExecutorIdentity(repository, workflow_ref, str(claims.get("run_id", "")), event)

    async def verify(self, token: str) -> ExecutorIdentity:
        # PyJWKClient télécharge le JWKS de façon synchrone (mis en cache 1 h) : hors de la boucle d'événements.
        return await asyncio.to_thread(self.verify_sync, token)


@lru_cache
def get_verifier() -> GitHubOIDCVerifier:
    return GitHubOIDCVerifier(get_settings())
