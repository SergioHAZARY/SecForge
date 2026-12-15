# syntax=docker/dockerfile:1.7
# Image backend SecForge (API + worker) : multi-stage, runtime distroless, non-root (UID 65532).
# Python 3.12 provient de l'image officielle ; seules ses bibliothèques partagées strictement
# nécessaires sont copiées dans distroless/cc (pas de shell, pas de gestionnaire de paquets).

ARG PYTHON_IMAGE=python:3.12.11-slim-bookworm
# checkov:skip=CKV_DOCKER_7: tag explicite « nonroot » via ARG (faux positif) — digest épinglé par Renovate
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian12:nonroot

FROM ${PYTHON_IMAGE} AS builder
# Correctifs de sécurité Debian : les .so copiés dans l'image finale (libssl, libffi…) en proviennent.
RUN apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/*
ENV PYTHONDONTWRITEBYTECODE=1 UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
COPY --from=ghcr.io/astral-sh/uv:0.7.12 /uv /usr/local/bin/uv
WORKDIR /src
COPY backend/pyproject.toml backend/uv.lock backend/README.md ./
RUN uv venv /venv --python /usr/local/bin/python3.12 \
 && VIRTUAL_ENV=/venv uv sync --frozen --no-dev --no-install-project --active
COPY backend/app ./app
COPY backend/migrations ./migrations
COPY backend/alembic.ini ./
RUN VIRTUAL_ENV=/venv uv sync --frozen --no-dev --no-editable --active
# Collecte des .so requis (hors glibc, fournie par distroless) pour python et les extensions natives.
RUN set -eux; mkdir -p /rootfs; \
    for f in /usr/local/bin/python3.12 $(find /usr/local/lib/python3.12/lib-dynload /venv -name '*.so*'); do \
      ldd "$f" 2>/dev/null | awk '/=> \//{print $3}'; \
    done | sort -u | grep -vE '/(libc|libm|libpthread|libdl|librt|libgcc_s|libstdc\+\+)\.so' \
         | grep -v 'ld-linux' | xargs -r -I{} cp --parents -L {} /rootfs; \
    rm -rf /usr/local/lib/python3.12/test /usr/local/lib/python3.12/ensurepip /usr/local/lib/python3.12/idlelib

FROM ${RUNTIME_IMAGE}
LABEL org.opencontainers.image.title="secforge-backend" \
      org.opencontainers.image.source="https://github.com/secforge/secforge" \
      org.opencontainers.image.licenses="MIT"
COPY --from=builder /rootfs/ /
COPY --from=builder /usr/local/bin/python3.12 /usr/local/bin/python3.12
COPY --from=builder /usr/local/lib/python3.12 /usr/local/lib/python3.12
COPY --from=builder --chown=65532:65532 /venv /venv
COPY --from=builder --chown=65532:65532 /src /app
ENV PATH=/venv/bin:/usr/local/bin \
    LD_LIBRARY_PATH=/usr/local/lib \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app
WORKDIR /app
USER 65532:65532
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
  CMD ["/venv/bin/python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2).status==200 else 1)"]
ENTRYPOINT ["/venv/bin/python"]
CMD ["-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--no-server-header"]
