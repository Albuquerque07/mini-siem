# mini-siem

SIEM para tráfego web. O caminho é log JSON do nginx → coletor → evento ECS → PostgreSQL → regras YAML → alertas e incidentes. A triagem acontece num painel autenticado. Roadmap da v2 no `README.md`.

## Estrutura

- `siem/`: coletor (`collector/`), normalizador (`normalize/`), motor de regras (`engine/`) e acesso ao banco (`store/`)
- `rules/`: regras de detecção em YAML, uma por arquivo, com técnica MITRE
- `db/migrations/`: esquema versionado; `db/roles.sql`: usuários com privilégio mínimo
- `api/` (FastAPI) e `dashboard/` (Next.js): triagem autenticada
- `lab/`: nginx, aplicação-isca, simulador e cenários de ataque
- `tests/detection/fixtures/`: casos positivo e negativo por regra. A IA sugere casos; quem decide o que uma regra deve pegar é o autor.

## Modo de trabalho

- Uma parte do núcleo por vez, seguida de um resumo dos conceitos-chave para estudo.
- Comentários só onde explicam o porquê de algo não óbvio; nada que repita o código.
- Commits só quando o autor pedir.

## Comandos

- `make env`: cria o `.env` com senhas aleatórias (a IA não lê o `.env`)
- `make up` / `make down` / `make clean`: sobe, para, para e apaga volumes
- `make tail`: acompanha o log JSON do nginx
- `make venv` e depois `make ci`: lint (ruff), tipos (mypy strict) e testes (pytest)

## Laboratório

- Rede `lab` 10.77.0.0/24: nginx .10, simuladores .11 (browse), .12 (search), .13 (login); .66 reservado ao atacante. Requisições do host aparecem como .1.
- Rede `siem`: banco e serviços do SIEM. O laboratório não enxerga o banco.
- Log: volume `nginx-logs`, arquivo `/var/log/nginx/siem/access.json`, uma linha JSON por requisição (`escape=json`), horário em UTC.

## Convenções

- Python 3.12, mypy strict, ruff. Código e comentários em português; README em inglês.
- Nada pela metade na `main`: ou o item está completo (código, teste, doc), ou não entra.
- Diário em `docs/diario/DD-MM-AAAA.md`: escrito pelo autor, a IA não edita.
