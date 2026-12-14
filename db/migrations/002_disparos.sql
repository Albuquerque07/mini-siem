-- Um registro por disparo. alerts e incidents são deduplicados por (regra, IP) e guardam
-- só o agregado: sem isto, um disparo novo apaga quando o anterior aconteceu (last_seen).
-- ts é o horário do evento; created_at, quando o motor gravou (tempo até a detecção).

CREATE TABLE alert_hits (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    alert_id    bigint      NOT NULL REFERENCES alerts (id),
    event_id    bigint      NOT NULL REFERENCES events (id),
    ts          timestamptz NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX alert_hits_alert_id_ts ON alert_hits (alert_id, ts);

CREATE TABLE incident_hits (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_id  bigint      NOT NULL REFERENCES incidents (id),
    event_id     bigint      NOT NULL REFERENCES events (id),
    ts           timestamptz NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX incident_hits_incident_id_ts ON incident_hits (incident_id, ts);
