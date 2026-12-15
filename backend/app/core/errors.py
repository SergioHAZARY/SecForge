"""Erreurs applicatives traduites (FR/EN) et gestionnaires d'exceptions."""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.core.i18n import pick_lang, t

log = logging.getLogger("secforge")


class AppError(Exception):
    def __init__(self, status_code: int, key: str, headers: dict[str, str] | None = None, **params: object):
        super().__init__(key)
        self.status_code = status_code
        self.key = key
        self.params = params
        self.headers = headers


def install_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def _app_error(request: Request, exc: AppError) -> JSONResponse:
        lang = pick_lang(request.headers.get("accept-language"))
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": exc.key, "detail": t(exc.key, lang, **exc.params)},
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError) -> JSONResponse:
        # On ne renvoie jamais la valeur saisie (peut contenir un mot de passe).
        errors = [{"loc": e.get("loc"), "msg": e.get("msg"), "type": e.get("type")} for e in exc.errors()]
        return JSONResponse(status_code=422, content={"error": "validation_error", "detail": errors})

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
        log.exception("unhandled_error path=%s", request.url.path)
        return JSONResponse(status_code=500, content={"error": "internal_error", "detail": "Internal error"})
