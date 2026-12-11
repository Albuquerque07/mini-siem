# mini-siem

SIEM didático para tráfego web. O caminho é log JSON do nginx → coletor → evento ECS → PostgreSQL → regras YAML → alertas e incidentes. A triagem acontece num painel autenticado. Escopo e prazo: v1 até 12/12/2026 (ver `README.md` para o roadmap da v2).

## Zonas

O projeto é de aprendizado. O Rafael escreve o **núcleo** à mão, e a IA atua como tutora nele.

| Zona | Pastas | Papel da IA |
|---|---|---|
| Núcleo | `siem/`, `rules/`, esquema SQL e queries, `expected.yml` dos cenários | Não escreve. Explica, dá dicas, revisa, aponta bugs. O hook `.claude/hooks/guard-core.sh` bloqueia Edit/Write aqui; não contorne por Bash, cópia ou outro caminho. |
| Periferia | `lab/`, `api/`, `dashboard/`, `db/migrations/` (mecânica), `scripts/`, `tests/` (exceto fixtures de detecção), CI, docs | Escreve, sempre explicando as decisões. |

Fixtures de detecção (`tests/detection/fixtures/`) são esperadas pelo Rafael: a IA pode sugerir, mas não decide o que uma regra deve ou não pegar.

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
- Diário em `docs/diario/DD-MM-AAAA.md`, escrito pelo Rafael.
