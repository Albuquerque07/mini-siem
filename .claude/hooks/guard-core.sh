#!/usr/bin/env bash
# Bloqueia edições da IA no núcleo (siem/ e rules/). Falha fechado: na dúvida, bloqueia.
set -uo pipefail

command -v jq >/dev/null || { echo "guard-core: jq não instalado, edição bloqueada" >&2; exit 2; }

file=$(jq -r '.tool_input.file_path // empty') || { echo "guard-core: entrada ilegível, edição bloqueada" >&2; exit 2; }
[ -z "$file" ] && exit 0

root=$(realpath -m "${CLAUDE_PROJECT_DIR:-$PWD}")
path=$(realpath -m "$file")

case "$path" in
  "$root"/siem/*|"$root"/rules/*)
    echo "Bloqueado: $path é núcleo. O Rafael escreve este código. Não tente contornar (Bash, outro caminho, cópia). Atue como tutor: explique, dê dicas, revise." >&2
    exit 2 ;;
esac
exit 0