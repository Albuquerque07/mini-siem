#!/usr/bin/env bash
# Hook opcional: bloqueia Edit/Write da IA em siem/ e rules/ (modo tutor). Falha fechado: na dúvida, bloqueia.
# Para ativar, registre-o em PreToolUse (matcher "Edit|Write") no .claude/settings.json.
set -uo pipefail

command -v jq >/dev/null || { echo "guard-core: jq não instalado, edição bloqueada" >&2; exit 2; }

file=$(jq -r '.tool_input.file_path // empty') || { echo "guard-core: entrada ilegível, edição bloqueada" >&2; exit 2; }
[ -z "$file" ] && exit 0

root=$(realpath -m "${CLAUDE_PROJECT_DIR:-$PWD}")
path=$(realpath -m "$file")

case "$path" in
  "$root"/siem/*|"$root"/rules/*)
    echo "Bloqueado: $path está no núcleo e o modo tutor está ativo. Não contorne (Bash, outro caminho, cópia): explique, dê dicas e revise." >&2
    exit 2 ;;
esac
exit 0