"""Rate limiting (fenêtre glissante) basé sur la librairie `limits` — Redis en prod, mémoire en test."""

from functools import lru_cache

from fastapi import Request
from limits import parse
from limits.aio.strategies import MovingWindowRateLimiter
from limits.storage import storage_from_string

from app.core.config import get_settings
from app.core.errors import AppError


@lru_cache
def _limiter() -> MovingWindowRateLimiter:
    uri = get_settings().limiter_storage
    # Les URIs "async+" sélectionnent les implémentations asyncio de limits.
    return MovingWindowRateLimiter(storage_from_string(f"async+{uri}"))


def client_ip(request: Request) -> str:
    # Derrière le reverse proxy, uvicorn --proxy-headers renseigne request.client à partir de X-Forwarded-For
    # uniquement pour les proxys de confiance (--forwarded-allow-ips) : on ne lit jamais l'en-tête brut.
    header = get_settings().client_ip_header
    if header:
        # Plateforme de confiance (ex. Vercel) qui écrase cet en-tête à la périphérie : première valeur.
        value = request.headers.get(header, "").split(",")[0].strip()
        if value:
            return value[:64]
    return request.client.host if request.client else "unknown"


class RateLimit:
    """Dépendance FastAPI : `Depends(RateLimit("login", "10/minute"))`."""

    def __init__(self, scope: str, limit: str | None = None):
        self.scope = scope
        self.limit = limit

    async def __call__(self, request: Request) -> None:
        limit = parse(self.limit or get_settings().rate_limit_default)
        key = f"{self.scope}:{client_ip(request)}"
        if not await _limiter().hit(limit, "secforge", key):
            raise AppError(429, "rate_limited", headers={"Retry-After": str(limit.get_expiry())})


def reset_limiter() -> None:
    _limiter.cache_clear()
