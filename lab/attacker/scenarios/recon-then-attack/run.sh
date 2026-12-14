#!/usr/bin/env bash
# Reconhecimento (varredura) seguido de ataque (força bruta), do mesmo IP. -> C02.
set -u
bash scenarios/scan/run.sh
sleep 3
bash scenarios/brute-force/run.sh
