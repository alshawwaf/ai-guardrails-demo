# Short commands for AI Guardrails Playground. "make" lists them.
#
# On your own computer and on a Dokploy host the data is in Docker volumes.
# Only "make destroy-data" deletes it.

COMPOSE ?= docker compose
LOCAL = $(COMPOSE) -f docker-compose.yml -f docker-compose.override.yml
PROD = $(COMPOSE) -f docker-compose.yml -f docker-compose.prod.yml
DEV = $(COMPOSE) -f docker-compose.dev.yml
# The backup service runs in every installation, so the data commands use it.
BACKUP = $(LOCAL) exec -T backup
PYTHON ?= python3
# The port to check: from the command line, else from .env, else 9000.
APP_PORT ?= $(or $(shell sed -n 's/^APP_PORT=\([0-9][0-9]*\).*/\1/p' .env 2>/dev/null | tail -n 1),9000)
# The port of nginx in "make prod".
NGINX_PORT ?= 80
ARGS ?=

.DEFAULT_GOAL := help
.PHONY: help up prod dev down logs health shell backup backup-download restore migrate destroy-data \
        install install-ml test test-frontend test-image lint format lock lock-upgrade audit check-deploy clean \
        aiguard-test aiguard-help aiguard-version aiguard-status aiguard-logs aiguard-run

help: ## List the commands
	@awk 'BEGIN { FS = ":.*## " } /^[a-z-]+:.*## / { printf "  %-18s %s\n", $$1, $$2 }' $(firstword $(MAKEFILE_LIST))

# --- Run -------------------------------------------------------------------

up: ## Start the app on port 9000 (or update it to the newest image)
	$(LOCAL) up -d --remove-orphans

prod: ## Start the app behind nginx on port 80
	$(PROD) up -d --remove-orphans

dev: ## Build and run the code in this folder, restart on changes
	$(DEV) up --build

down: ## Stop and remove the containers; the data stays
	$(PROD) --profile debug down --remove-orphans
	$(DEV) down --remove-orphans

logs: ## Follow the app's log
	$(LOCAL) logs -f web

health: ## Ask the app whether it is up: on its own port, then behind nginx
	@for port in $(APP_PORT) $(NGINX_PORT); do \
	  answer="$$(curl -fsS --max-time 10 "http://localhost:$$port/health" 2>/dev/null)" || continue; \
	  case "$$answer" in *'"healthy"'*) echo "The app is up on port $$port: $$answer"; exit 0 ;; esac; \
	done; echo "The app does not answer on port $(APP_PORT) or $(NGINX_PORT)." >&2; exit 1

shell: ## Open a shell in the app's container
	$(LOCAL) exec web bash

# --- Data ------------------------------------------------------------------

backup: ## Back up the database, the keys and Gateway Mode's state now
	$(BACKUP) python scripts/backup.py

backup-download: ## Copy the newest backup to ./backups on this computer
	@mkdir -p backups
	@newest="$$($(BACKUP) sh -c 'ls /app/backups/guardrails-*.tar.gz | tail -n 1')" && [ -n "$$newest" ] \
	  && $(LOCAL) cp "backup:$$newest" backups/ \
	  && chmod 600 "backups/$$(basename "$$newest")" \
	  && echo "Saved backups/$$(basename "$$newest"). It contains keys: store it like a password."

restore: ## Put a backup back: make restore FILE=backups/guardrails-....tar.gz
	@[ -n "$(FILE)" ] && [ -f "$(FILE)" ] || { echo "Name the backup file: make restore FILE=backups/guardrails-....tar.gz" >&2; exit 1; }
	$(LOCAL) stop web
	@$(BACKUP) python scripts/restore.py --yes - < "$(FILE)"; result=$$?; $(LOCAL) start web && exit $$result

migrate: ## Move the data of an older version into volumes; run before the update
	bash scripts/migrate_to_volumes.sh $(ARGS)

destroy-data: ## Delete ALL data, after one last backup: make destroy-data CONFIRM=yes
	@[ "$(CONFIRM)" = yes ] || { echo "This deletes the database, the saved keys, the logs and all backups in Docker. To go on: make destroy-data CONFIRM=yes" >&2; exit 1; }
	$(MAKE) backup
	$(MAKE) backup-download
	$(PROD) --profile debug down -v

# --- Work on the code ------------------------------------------------------

install: ## Install the app (without LLM Guard) and the tools into the active Python environment
	$(PYTHON) -m pip install --no-deps --require-hashes -r requirements-dev.txt

install-ml: ## Add LLM Guard, as in the image: Linux on x86_64 and Python 3.12 only
	$(PYTHON) -m pip install --no-deps --require-hashes -r requirements-torch.txt
	$(PYTHON) -m pip install --no-deps --require-hashes -r requirements.txt

test: ## Run all tests
	$(PYTHON) -m pytest -q

test-frontend: ## Run the unit tests of the JavaScript (need Node.js)
	$(if $(wildcard tests/frontend/*.test.mjs),node --test $(wildcard tests/frontend/*.test.mjs),@echo "There are no JavaScript tests.")

test-image: ## Build the image from this folder, start it and check it
	docker build -t ai-guardrails-demo:test .
	$(PYTHON) scripts/smoke_test.py ai-guardrails-demo:test

lint: ## Look for errors in the Python code, the shell scripts and the JavaScript
	$(PYTHON) -m ruff check .
	@for script in scripts/*.sh; do bash -n "$$script" || exit 1; done
	bash scripts/check_javascript.sh

format: ## Format the files given in ARGS: make format ARGS=scripts/backup.py
	@[ -n "$(ARGS)" ] || { echo "Name the files: make format ARGS=scripts/backup.py" >&2; exit 1; }
	$(PYTHON) -m ruff format $(ARGS)

lock: ## Write the lock files after a change in a requirements*.in file
	$(PYTHON) scripts/lock_requirements.py

lock-upgrade: ## Move the lock files to newer versions: of all packages, or of those in ARGS
	$(PYTHON) scripts/lock_requirements.py --upgrade $(ARGS)

audit: ## List known security problems of the locked packages, also the accepted ones
	$(PYTHON) -m pip_audit --require-hashes --disable-pip -r requirements.txt

check-deploy: ## Check the Docker, Compose and nginx files
	$(PYTHON) scripts/check_deploy_config.py --self-test

clean: ## Remove containers and caches; never touches data
	$(MAKE) down
	find . -name __pycache__ -type d -not -path './.venv/*' -prune -exec rm -rf {} +
	rm -rf .pytest_cache .ruff_cache htmlcov .coverage

# --- aiguard, the command line of Gateway Mode (docs/GATEWAY_MODE.md) -------

aiguard-test: ## Run the aiguard tests only (need pytest and cryptography)
	$(PYTHON) -m pytest tests/core -q

aiguard-help: ## Show the aiguard commands
	$(PYTHON) -m aiguard --help

aiguard-version: ## Show the aiguard version
	$(PYTHON) -m aiguard version

aiguard-status: ## Show the last server, rollback points, log and report
	$(PYTHON) -m aiguard status

aiguard-logs: ## Show warnings and errors from the latest aiguard run
	$(PYTHON) -m aiguard logs --errors

aiguard-run: ## Run an aiguard command: make aiguard-run ARGS="preflight --server X"
	$(PYTHON) -m aiguard $(ARGS)
