# syntax=docker/dockerfile:1.7
# Frontend SecForge : build Vite (Node) puis service statique par nginx distroless non-root (Chainguard).
ARG NODE_IMAGE=node:22.16.0-alpine3.22
# checkov:skip=CKV_DOCKER_7: l'offre gratuite Chainguard ne publie que :latest — le digest est épinglé par Renovate (pinDigests)
ARG RUNTIME_IMAGE=cgr.dev/chainguard/nginx:latest

# Build Vite sur l'architecture du builder : la sortie est statique, identique pour amd64/arm64.
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS build
ENV PNPM_HOME=/pnpm CI=true
RUN corepack enable && corepack prepare pnpm@10.12.1 --activate
WORKDIR /app
COPY frontend/package.json frontend/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile --ignore-scripts
COPY frontend/ ./
RUN pnpm build

# Sonde de santé statique (pas de curl/shell dans l'image finale).
FROM ${NODE_IMAGE} AS healthcheck
RUN apk add --no-cache gcc musl-dev
COPY deploy/docker/healthcheck/healthcheck.c /src/healthcheck.c
RUN gcc -static -Os -Wall -o /healthcheck /src/healthcheck.c && strip /healthcheck

FROM ${RUNTIME_IMAGE}
LABEL org.opencontainers.image.title="secforge-frontend" \
      org.opencontainers.image.licenses="MIT"
COPY deploy/docker/nginx.conf /etc/nginx/nginx.conf
COPY deploy/docker/proxy_params.conf /etc/nginx/proxy_params.conf
COPY --from=build /app/dist /usr/share/nginx/html
COPY --from=healthcheck /healthcheck /usr/local/bin/healthcheck
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --retries=3 CMD ["/usr/local/bin/healthcheck", "8080", "/healthz"]
ENTRYPOINT ["/usr/sbin/nginx", "-g", "daemon off;"]
