# SecForge — commandes de développement et d'exploitation.
SHELL := /bin/sh
COMPOSE ?= docker compose
UV ?= uv
PNPM ?= pnpm

.PHONY: help env up down logs ps test test-backend test-cli test-frontend lint lint-backend lint-cli \
        lint-frontend scan-self e2e migrate build sbom fmt clean

help: ## Affiche cette aide
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

env: ## Génère .env avec des secrets aléatoires
	@./scripts/gen-env.sh

up: env ## Construit et démarre toute la pile (http://localhost:8080)
	$(COMPOSE) up -d --build
	@echo "SecForge : http://localhost:8080"

down: ## Arrête la pile
	$(COMPOSE) down

logs: ## Suit les journaux
	$(COMPOSE) logs -f --tail=100

ps:
	$(COMPOSE) ps

migrate: ## Applique les migrations Alembic
	$(COMPOSE) run --rm migrate

build: ## Construit les images
	$(COMPOSE) build

test: test-backend test-cli test-frontend ## Lance tous les tests

test-backend:
	cd backend && $(UV) sync --frozen && $(UV) run pytest --cov --cov-report=term-missing

test-cli:
	cd cli && $(UV) sync --frozen && $(UV) run pytest

test-frontend:
	cd frontend && $(PNPM) install --frozen-lockfile && $(PNPM) test -- --run && $(PNPM) build

lint: lint-backend lint-cli lint-frontend ## Analyse statique (ruff, mypy, eslint, tsc)

lint-backend:
	cd backend && $(UV) run ruff check . && $(UV) run ruff format --check . && $(UV) run mypy app

lint-cli:
	cd cli && $(UV) run ruff check . && $(UV) run ruff format --check .

lint-frontend:
	cd frontend && $(PNPM) lint && $(PNPM) exec tsc -b

fmt: ## Formate le code
	cd backend && $(UV) run ruff format . && $(UV) run ruff check --fix .
	cd cli && $(UV) run ruff format . && $(UV) run ruff check --fix .

scan-self: ## SecForge s'analyse lui-même (Semgrep, Gitleaks, Trivy, Checkov) — échec si CRITICAL
	./scripts/scan-self.sh

e2e: ## Test de bout en bout : pile compose + CLI + dépôt de démonstration
	./scripts/e2e.sh

sbom: ## SBOM CycloneDX du projet (Syft en conteneur)
	docker run --rm -v "$(CURDIR):/src:ro" anchore/syft:v1.57.2 scan dir:/src -o cyclonedx-json > sbom.cdx.json

clean:
	rm -rf backend/.pytest_cache backend/.coverage cli/.pytest_cache frontend/dist reports
