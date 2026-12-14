#!/usr/bin/env bash
# Força bruta no login. A lista é só para o laboratório: senhas-engodo + a credencial
# conhecida da isca, perto do fim, para gerar dezenas de 401 antes do acerto. -> R03.
set -u
python3 - <<'PY' > /tmp/passwords.txt
import os, secrets
real = os.environ["BAIT_PASSWORD"]
decoys = [secrets.token_hex(6) for _ in range(28)]
decoys.insert(26, real)  # ~26 falhas (401) antes do sucesso: acima do limiar da R03
print("\n".join(decoys))
PY
host="${TARGET#http://}"; host="${host%%/*}"
# 1= ensina o Hydra que 401 é senha errada (senão ele acha que é autenticação HTTP e
# aborta); 2= que 302 é sucesso. É o que a isca faz: 401 na falha, 302 no acerto.
hydra -l "${BAIT_USER}" -P /tmp/passwords.txt -t 4 -f "${host}" \
  http-post-form "/login:username=^USER^&password=^PASS^:1=:2="
