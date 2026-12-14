#!/usr/bin/env bash
# Injeção de SQL no parâmetro de busca. -> R04 (e R06 pelo UA do sqlmap).
set -u
sqlmap -u "${TARGET}/search?q=teclado" -p q --batch --flush-session \
  --level=2 --risk=2 --technique=BEU --delay=0.1
