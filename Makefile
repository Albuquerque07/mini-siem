.DEFAULT_GOAL := help
COMPOSE := docker compose
PY := .venv/bin/python

# O compose exige todas as senhas até no down; com .env desatualizado, down/clean
# usam valores descartáveis (variável de ambiente tem precedência sobre o .env).
NO_SECRETS := $(shell sed -n 's/^\([A-Z_]*_PASSWORD\)=.*/\1=nao-usada/p' .env.example)

.PHONY: help env env-update up down clean ps logs tail migrate venv lint fmt typecheck test test-db attack attack-all coverage e2e ci

help: ## Lista os comandos
	@grep -E '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'

env: ## Cria o .env com senhas aleatórias (não sobrescreve)
	@test -f .env && echo ".env já existe, nada feito" || { \
	  python3 scripts/make_env.py .env.example > .env && chmod 600 .env && echo ".env criado"; }

env-update: ## Acrescenta ao .env as variáveis novas do .env.example (não altera as existentes)
	@test -f .env || { echo "falta o .env: rode 'make env'"; exit 1; }
	@novas="$$(python3 scripts/make_env.py .env.example --missing .env)"; \
	  if [ -n "$$novas" ]; then printf '%s\n' "$$novas" >> .env && \
	    echo "acrescentadas: $$(printf '%s\n' "$$novas" | cut -d= -f1 | tr '\n' ' ')"; \
	  else echo "nada a acrescentar"; fi

up: ## Sobe o ambiente
	@test -f .env || { echo "falta o .env: rode 'make env'"; exit 1; }
	$(COMPOSE) up -d --build

down: ## Para o ambiente (mantém volumes)
	$(NO_SECRETS) $(COMPOSE) down

clean: ## Para e apaga volumes (logs e banco)
	$(NO_SECRETS) $(COMPOSE) down -v

ps: ## Estado dos serviços
	$(COMPOSE) ps

logs: ## Logs dos serviços
	$(COMPOSE) logs -f --tail=50

tail: ## Acompanha o log JSON do nginx
	$(COMPOSE) exec nginx tail -f /var/log/nginx/siem/access.json

migrate: ## Aplica migrações e usuários do banco (já roda no make up)
	$(COMPOSE) run --rm --build migrate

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

attack-all: ## Roda todos os cenários de ataque contra o laboratório
	$(COMPOSE) --profile attack run --rm --build attacker all

attack: ## Roda um cenário: make attack name=sqli
	@test -n "$(name)" || { echo "uso: make attack name=<cenário>"; exit 1; }
	$(COMPOSE) --profile attack run --rm --build attacker $(name)

# Com o uid do host: reports/ é um bind mount do seu usuário, e o uid da imagem não grava nele.
coverage: ## Gera reports/coverage.md a partir do que os ataques produziram
	$(COMPOSE) --profile attack run --rm --build --user "$$(id -u):$$(id -g)" coverage

test-db: ## Testes de banco em Postgres efêmero isolado (privilégios e restrições)
	@$(COMPOSE) --profile test run --rm --build db-tests; st=$$?; \
	  $(NO_SECRETS) $(COMPOSE) --profile test rm -fsv db-test migrate-test >/dev/null 2>&1 || true; \
	  exit $$st

e2e: ## Teste end-to-end local: sobe, ataca e confere a cobertura (precisa de Docker)
	bash scripts/e2e.sh

ci: lint typecheck test ## Tudo que o CI roda (menos gitleaks)
