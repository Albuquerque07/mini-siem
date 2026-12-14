# mini-siem

Um SIEM funcional para tráfego web. Os logs de acesso do nginx são transformados em
eventos, cinco regras de detecção e uma correlação geram alertas e incidentes, e um painel
autenticado conduz a triagem. Todo o ambiente sobe localmente com Docker Compose, num
laboratório isolado onde clientes simulados e cenários de ataque produzem o tráfego que o
SIEM observa.

O projeto demonstra, de ponta a ponta, o caminho que um evento de segurança percorre num
SIEM real — da coleta do log à decisão do analista — com as preocupações de robustez,
determinismo e privilégio mínimo que esse caminho exige.

> Projeto de laboratório. Os ataques têm como único alvo a própria aplicação-isca, numa rede
> Docker que não alcança o banco de dados nem o host.

## Visão geral

O fluxo é linear e observável em cada etapa:

```
log JSON do nginx → coletor → evento ECS → PostgreSQL → regras → alertas e incidentes → triagem
```

Cada requisição que chega ao laboratório passa pelo nginx, que a registra como uma linha
JSON. O coletor lê esse arquivo e guarda cada linha como um evento normalizado no padrão
ECS. O motor de regras avalia os eventos em janelas de tempo e por padrões, agrupa
disparos repetidos num único alerta e correlaciona reconhecimento seguido de ataque num
incidente. A API e o painel apresentam alertas e incidentes para o analista investigar e
classificar.

## Arquitetura (C4)

O modelo C4 completo (níveis de Contexto e Contêineres) está em
[`docs/architecture/workspace.dsl`](docs/architecture/workspace.dsl), em formato
Structurizr. Em resumo:

**Contexto.** Dois atores interagem com o sistema. O **atacante** envia requisições e
ataques contra a aplicação exposta. O **analista** investiga e classifica o que o SIEM
detectou. O mini-siem fica no meio: observa o tráfego e dá suporte à triagem.

**Contêineres.** O sistema é dividido em duas redes isoladas:

```
        Rede lab (10.77.0.0/24)                 │            Rede siem
                                                │
  simuladores ─┐                                │     ┌──────────────────┐
  kit de ataque┼─▶ nginx ─▶ aplicação-isca      │     │    PostgreSQL     │
               │     │                          │     └──────────────────┘
               │     └─▶ log JSON (volume) ──────────▶  coletor (somente leitura)
               │                                │            │
                                                │          motor ─▶ alertas / incidentes
  analista ─────────────────────────────────────────────▶  painel ─▶ API
                                                │
            (a rede lab não tem rota até o banco)
```

- **nginx** — porta de entrada e **fonte de dados** do SIEM; registra uma linha JSON por
  requisição (`escape=json`).
- **Aplicação-isca** — superfície mínima e realista (login, páginas, busca) que gera o
  tráfego a ser observado.
- **Simulador** — três perfis de tráfego legítimo e determinístico (navegação, busca,
  login com erro ocasional).
- **Coletor** e **Motor de regras** — o núcleo do SIEM: ingestão com checkpoint e detecção.
- **API** (FastAPI) e **Painel** (Next.js) — autenticação e triagem.
- **PostgreSQL 16** — eventos, alertas, incidentes (com o histórico de disparos de cada
  um), checkpoints, linhas rejeitadas e auditoria.

A separação em duas redes é deliberada: o laboratório (alvos, tráfego e ataques) não tem
rota até a rede `siem`, de modo que um comprometimento da aplicação-isca não alcança o
banco de dados.

## Segurança e modelo de ameaças

A segurança é tratada como requisito de projeto, não como complemento. O modelo STRIDE
completo está em [`docs/threat-model/mini-siem.json`](docs/threat-model/mini-siem.json)
(formato OWASP Threat Dragon). As ameaças principais e suas mitigações:

| Ameaça | Onde | Mitigação |
|---|---|---|
| Injeção no log por URL ou User-Agent (aspas, bytes de controle, quebras de linha) | nginx / normalizador | `escape=json` no nginx; o normalizador neutraliza byte nulo e UTF-8 inválido e preserva a linha bruta |
| Perda ou duplicação de eventos após reinício | coletor | Eventos e offset gravados numa única transação; `request_id` único |
| Linha malformada ou gigante travando a ingestão | coletor | Linhas inválidas vão para `rejected_lines` com os bytes originais; a ingestão continua |
| Coletor adultera as evidências | volume de log | O coletor monta o volume **somente leitura** |
| Serviço faz mais do que lhe cabe | PostgreSQL | Usuários por serviço com privilégio de tabela, coluna e linha; ninguém tem `DELETE` |
| Atacante alcança o banco | rede | Banco na rede `siem`, inacessível a partir da rede `lab`; sem porta no host |
| Acesso não autenticado à triagem | API | Toda rota (exceto saúde e login) exige sessão; cookie `HttpOnly` + `SameSite=strict`; login com limite de tentativas |
| SQL injection pelos filtros da API | API | Todos os valores são parâmetros ligados; os filtros só escolhem entre trechos fixos |
| Mudança de status sem rastro | API | Status e auditoria gravados na mesma transação; `audit_log` é somente-acréscimo |
| XSS armazenado a partir de dados de evento | painel | Dados renderizados como texto (React) sob uma Content-Security-Policy estrita com nonce |

Em uma frase: **todo dado controlado pelo atacante (URL, User-Agent, corpo) é tratado como
hostil em cada etapa** — ao registrar, ao normalizar, ao consultar e ao exibir.

## Detecções

Cada regra é um arquivo YAML em `rules/`, carrega uma técnica MITRE ATT&CK e acompanha uma
fixture positiva e uma negativa que rodam no CI.

| ID  | Detecção                  | Lógica                                                     | MITRE               |
|-----|---------------------------|------------------------------------------------------------|---------------------|
| R03 | Força bruta no login web  | ≥ N respostas `401` em `POST /login` do mesmo IP na janela | T1110.001           |
| R04 | SQLi na URL               | Padrões de SQLi após decodificação simples e dupla         | T1190               |
| R05 | Varredura de rotas        | ≥ N respostas `404` em caminhos distintos na janela        | T1595.003           |
| R06 | Scanner conhecido         | User-Agent de sqlmap, Nikto, ffuf ou Hydra                 | T1595.002           |
| R07 | Pico de requisições       | Taxa por IP acima de N por segundo                         | T1499               |
| C02 | Reconhecimento e ataque   | R05 seguida de R03/R04 do mesmo IP abre um incidente       | T1595 → T1110/T1190 |

Os limiares são calibrados contra o tráfego do simulador, de modo que o tráfego legítimo
não gera alertas — verificado no histórico de log do próprio laboratório.

Um **kit de ataque** com seis cenários (ffuf, sqlmap, Hydra, Nikto, um script de pico e
reconhecimento-seguido-de-ataque) produz o tráfego hostil, e um relatório de cobertura
(`reports/coverage.md`) registra, por cenário, o esperado, o obtido, o tempo até o alerta e
os falsos positivos.

## Como rodar

Requisitos: Docker (com Compose) e Make.

```sh
make env          # cria o .env com senhas aleatórias
make up           # constrói e sobe todos os serviços
make tail         # acompanha o log JSON do nginx
```

Abra o painel em <http://127.0.0.1:3000> e entre com `DASHBOARD_USER` /
`DASHBOARD_PASSWORD` do seu `.env`. Os simuladores já geram tráfego legítimo; rode os
cenários de ataque para produzir alertas:

```sh
make attack-all   # roda os seis cenários contra o laboratório
make coverage     # gera reports/coverage.md
```

Para encerrar: `make down` (mantém os dados) ou `make clean` (apaga os volumes de log e
banco).

### Desenvolvimento

```sh
make venv         # ambiente Python local para lint e testes
make ci           # ruff (lint + formatação), mypy strict, pytest (unitários + detecção)
make test-db      # testes que precisam de um PostgreSQL real (privilégios, reinício, API)
make e2e          # teste de ponta a ponta local: sobe, ataca e confere a cobertura
```

## Decisões de projeto

- **Eventos em ECS.** O normalizador emite campos do Elastic Common Schema, então o modelo
  de dados não fica preso ao nginx e uma fonte futura (SSH, PostgreSQL) encaixa sem
  remodelar as tabelas.
- **Ingestão exatamente uma vez.** O coletor grava os eventos e o offset do arquivo numa só
  transação, e `request_id` é único; um reinício nunca perde nem duplica eventos. A queda é
  o caminho normal de recuperação: o processo encerra e o Compose o reinicia a partir do
  checkpoint.
- **Robustez contra entrada hostil.** O `escape=json` do nginx impede que URLs e
  User-Agents quebrem o log; o normalizador neutraliza byte nulo e UTF-8 inválido, de modo
  que uma única requisição forjada não derruba a ingestão nem escapa da detecção ao ser
  rejeitada.
- **Privilégio mínimo no banco.** `siem_ingest`, `siem_engine` e `siem_api` recebem apenas
  os privilégios de tabela, coluna e linha de que precisam. O coletor nem consegue ler os
  eventos de volta; a API só muda status e veredito; a auditoria é somente-acréscimo para
  todos. Cada restrição tem teste.
- **Deduplicação e correlação no esquema.** Um índice único parcial garante um alerta aberto
  por regra e IP; disparos repetidos somam `hit_count` no alerta aberto, e cada disparo fica
  registrado em `alert_hits`. Uma restrição
  `CHECK` torna impossível um alerta fechado sem veredito.
- **Defesa em profundidade na interface.** O painel nunca expõe o banco; o navegador só fala
  com o Next.js, que repassa `/api` pela rede interna. Dados de evento são renderizados como
  texto, sob uma CSP estrita.

## Limitações

- O coletor percebe truncamento e troca de arquivo (inode novo), mas não lê o arquivo
  rotacionado: o que o nginx gravar nele entre a renomeação e a reabertura do log se perde.
  O nginx do laboratório não rotaciona, então isso não é exercitado aqui.
- Uma única conta de analista, definida no `.env`; sem papéis ou múltiplos usuários.
- O bloqueio após 10 senhas erradas vale para a conta, não por origem: quem alcança o painel
  consegue bloquear o analista por 5 minutos. Bloquear por IP exigiria um IP confiável, e a
  API só vê o contêiner do painel (por isso é esse o IP gravado na auditoria; o
  `X-Forwarded-For` é ignorado, porque o navegador o forjaria).
- As sessões vivem na memória da API, então reiniciar a API desconecta todos.
- As janelas do motor vivem na memória e são reconstruídas a partir dos eventos recentes no
  reinício; não são particionadas, logo há uma única instância do motor.

## Roadmap (v2)

- OpenSSH e PostgreSQL como fontes adicionais, com as regras R01, R02, R08 e as correlações
  C01 e C03.
- Detecção de anomalias (Isolation Forest) ao lado das regras.
- Notificação por webhook.
- Tratamento de rotação de log no coletor.
- Linha do tempo dedicada por IP e página de cobertura MITRE.
- Trivy, pip-audit e teste end-to-end no CI (na v1 o e2e roda localmente com `make e2e`).
