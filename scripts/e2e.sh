#!/usr/bin/env bash
# Teste end-to-end local (make e2e): sobe a stack, gera ataques e confere que o painel
# mostra alertas e um incidente. Roda localmente, não no CI (precisa de Docker e das
# imagens de ataque). Sai com código != 0 se a cobertura esperada não aparecer.
set -euo pipefail
cd "$(dirname "$0")/.."

BASE="http://127.0.0.1:3000"

echo ">> subindo a stack"
make up
echo ">> aguardando o painel"
for _ in $(seq 1 30); do
  if curl -fsS "${BASE}/login" >/dev/null 2>&1; then break; fi
  sleep 2
done

echo ">> rodando os cenários de ataque"
make attack-all

echo ">> gerando o relatório de cobertura"
make coverage
echo
cat reports/coverage.md
echo

if grep -q "❌" reports/coverage.md; then
  echo ">> FALHA: algum cenário não foi detectado como esperado" >&2
  exit 1
fi
echo ">> OK: todos os cenários detectados"
