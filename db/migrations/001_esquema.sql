-- Esquema inicial. Privilégios de cada usuário em db/roles.sql.
-- Status e severidade são text + CHECK em vez de ENUM: acrescentar valor é só trocar a restrição.

-- Evento ECS. Colunas em snake_case porque os nomes ECS têm ponto:
--   ts → @timestamp, source_ip → source.ip, url_original → url.original,
--   user_agent → user_agent.original, original → event.original, request_id → http.request.id
CREATE TABLE events (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    request_id      text        NOT NULL UNIQUE,  -- chave de idempotência do coletor
    ts              timestamptz NOT NULL,
    source_ip       inet        NOT NULL,
    http_method     text        NOT NULL,
    http_version    text        NOT NULL,
    url_original    text        NOT NULL,
    url_decoded     text        NOT NULL,
    url_decoded2    text        NOT NULL,         -- pega payload codificado duas vezes (%2527)
    url_path        text        NOT NULL,
    status          smallint    NOT NULL CHECK (status BETWEEN 100 AND 599),
    response_bytes  bigint      NOT NULL CHECK (response_bytes >= 0),
    duration_ms     integer     NOT NULL CHECK (duration_ms >= 0),
    user_agent      text        NOT NULL,
    referer         text        NOT NULL,
    original        text        NOT NULL,         -- linha bruta: permite reprocessar se o parser errar
    ingested_at     timestamptz NOT NULL DEFAULT now()
);

-- Igualdade antes de intervalo: "eventos do IP X entre T1 e T2".
CREATE INDEX events_source_ip_ts ON events (source_ip, ts);
CREATE INDEX events_ts ON events (ts);

CREATE TABLE rejected_lines (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source       text        NOT NULL,
    byte_offset  bigint      NOT NULL CHECK (byte_offset >= 0),
    raw          bytea       NOT NULL,  -- bytea: text recusa byte nulo e UTF-8 inválido
    reason       text        NOT NULL,
    rejected_at  timestamptz NOT NULL DEFAULT now()
);

-- Coletor guarda offset no arquivo; motor guarda o id do último evento avaliado.
-- RLS: cada usuário só vê e altera as próprias linhas.
CREATE TABLE checkpoints (
    name        text        PRIMARY KEY,
    owner       name        NOT NULL DEFAULT current_user,
    position    bigint      NOT NULL CHECK (position >= 0),
    file_size   bigint      CHECK (file_size >= 0),  -- se o arquivo encolher, foi truncado
    updated_at  timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE checkpoints ENABLE ROW LEVEL SECURITY;
CREATE POLICY checkpoints_own_rows ON checkpoints
    USING (owner = current_user)
    WITH CHECK (owner = current_user);

CREATE TABLE incidents (
    id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    correlation_id    text        NOT NULL,
    title             text        NOT NULL,
    severity          text        NOT NULL CHECK (severity IN ('baixa', 'media', 'alta', 'critica')),
    mitre_techniques  text[]      NOT NULL,
    source_ip         inet        NOT NULL,
    first_seen        timestamptz NOT NULL,
    last_seen         timestamptz NOT NULL,
    status            text        NOT NULL DEFAULT 'novo'
                                  CHECK (status IN ('novo', 'investigando', 'fechado')),
    resolution        text        CHECK (resolution IN ('vp', 'fp')),
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    CHECK (last_seen >= first_seen),
    CHECK ((status = 'fechado') = (resolution IS NOT NULL))  -- fechado exige veredito
);

CREATE UNIQUE INDEX incidents_one_open ON incidents (correlation_id, source_ip)
    WHERE status <> 'fechado';

CREATE TABLE alerts (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    rule_id          text        NOT NULL,
    rule_name        text        NOT NULL,
    severity         text        NOT NULL CHECK (severity IN ('baixa', 'media', 'alta', 'critica')),
    mitre_technique  text        NOT NULL CHECK (mitre_technique ~ '^T[0-9]{4}(\.[0-9]{3})?$'),
    source_ip        inet        NOT NULL,
    first_seen       timestamptz NOT NULL,
    last_seen        timestamptz NOT NULL,
    hit_count        integer     NOT NULL DEFAULT 1 CHECK (hit_count >= 1),
    first_event_id   bigint      NOT NULL REFERENCES events (id),
    last_event_id    bigint      NOT NULL REFERENCES events (id),
    incident_id      bigint      REFERENCES incidents (id),
    status           text        NOT NULL DEFAULT 'novo'
                                 CHECK (status IN ('novo', 'investigando', 'fechado')),
    resolution       text        CHECK (resolution IN ('vp', 'fp')),
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CHECK (last_seen >= first_seen),
    CHECK ((status = 'fechado') = (resolution IS NOT NULL))
);

-- Deduplicação: um alerta aberto por (regra, IP). Disparos seguintes viram
-- ON CONFLICT DO UPDATE (hit_count, last_seen) em vez de alerta novo.
CREATE UNIQUE INDEX alerts_one_open ON alerts (rule_id, source_ip)
    WHERE status <> 'fechado';

CREATE INDEX alerts_status_last_seen ON alerts (status, last_seen DESC);
CREATE INDEX alerts_source_ip_first_seen ON alerts (source_ip, first_seen);
CREATE INDEX alerts_incident_id ON alerts (incident_id) WHERE incident_id IS NOT NULL;

-- Só INSERT: ninguém tem UPDATE ou DELETE aqui.
CREATE TABLE audit_log (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at          timestamptz NOT NULL DEFAULT now(),
    actor       text        NOT NULL,
    action      text        NOT NULL,
    entity      text        CHECK (entity IN ('alert', 'incident')),
    entity_id   bigint,
    old_value   text,
    new_value   text,
    source_ip   inet,
    CHECK ((entity IS NULL) = (entity_id IS NULL))
);

CREATE INDEX audit_log_entity ON audit_log (entity, entity_id) WHERE entity IS NOT NULL;
