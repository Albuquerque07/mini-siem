.DEFAULT_GOAL := help
COMPOSE := docker compose
PY := .venv/bin/python

.PHONY: help env up down clean ps logs tail venv lint fmt typecheck test ci

help: ## Lista os comandos
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'

env: ## Cria o .env com senhas aleatórias (não sobrescreve)
	@test -f .env && echo ".env já existe, nada feito" || { \
	  sed -e "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$$(python3 -c 'import secrets;print(secrets.token_urlsafe(24))')/" \
	      -e "s/^BAIT_PASSWORD=.*/BAIT_PASSWORD=$$(python3 -c 'import secrets;print(secrets.token_urlsafe(12))')/" \
	      .env.example > .env && chmod 600 .env && echo ".env criado"; }

up: ## Sobe o ambiente
	@test -f .env || { echo "falta o .env: rode 'make env'"; exit 1; }
	$(COMPOSE) up -d --build

down: ## Para o ambiente (mantém volumes)
	$(COMPOSE) down

clean: ## Para e apaga volumes (logs e banco)
	$(COMPOSE) down -v

ps: ## Estado dos serviços
	$(COMPOSE) ps

logs: ## Logs dos serviços
	$(COMPOSE) logs -f --tail=50

tail: ## Acompanha o log JSON do nginx
	$(COMPOSE) exec nginx tail -f /var/log/nginx/siem/access.json

venv: ## Cria o ambiente Python de desenvolvimento
	python3 -m venv .venv && $(PY) -m pip install -q -r requirements-dev.txt

lint: ## Ruff (lint e formatação)
	$(PY) -m ruff check .
	$(PY) -m ruff format --check .

fmt: ## Formata o código
	$(PY) -m ruff format .
	$(PY) -m ruff check --fix .

typecheck: ## Mypy
	$(PY) -m mypy

test: ## Testes unitários e de detecção
	$(PY) -m pytest

ci: lint typecheck test ## Tudo que o CI roda (menos gitleaks)
