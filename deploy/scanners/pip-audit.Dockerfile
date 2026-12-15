# syntax=docker/dockerfile:1.7
# pip-audit n'a pas d'image officielle : image minimale, non-root, version épinglée.
# Publiée par le pipeline sous sergiorb2026/secforge-pip-audit:<version>.
FROM python:3.12.11-slim-bookworm
ARG PIP_AUDIT_VERSION=2.9.0
# Correctifs de sécurité Debian de la base (le tag Python peut précéder des DSA récentes).
RUN apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir "pip-audit==${PIP_AUDIT_VERSION}" \
 && useradd --uid 65532 --no-create-home --shell /usr/sbin/nologin scanner
USER 65532:65532
ENV HOME=/tmp PIP_DISABLE_PIP_VERSION_CHECK=1
# Conteneur « exécuter puis sortir » lancé par le worker : pas de service à sonder.
HEALTHCHECK NONE
ENTRYPOINT ["pip-audit"]
