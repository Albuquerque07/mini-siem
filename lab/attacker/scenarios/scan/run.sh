#!/usr/bin/env bash
# Varredura de rotas: pede uma lista de caminhos; a maioria responde 404. -> R05 (e R06 pelo UA do ffuf).
set -u
ffuf -u "${TARGET}/FUZZ" -w wordlists/paths.txt -mc all -t 20 -p 0.05 -s
