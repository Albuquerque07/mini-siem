-- Usuários com privilégio mínimo. Declarativo: revoga tudo e concede de novo a cada
-- `make migrate`, então rodar duas vezes dá o mesmo resultado. Senhas vêm do .env (migrate.py).
--
--                  events     rejected  checkpoints  alerts        incidents     *_hits  audit_log
--   siem_ingest    I          I         S I U (rls)  -             -             -       -
--   siem_engine    S          -         S I U (rls)  S I U(motor)  S I U(motor)  I       -
--   siem_api       S          -         -            S U(triagem)  S U(triagem)  -       S I
--
-- Ninguém tem DELETE.

DO $$
DECLARE
    r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['siem_ingest', 'siem_engine', 'siem_api'] LOOP
        IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = r) THEN
            EXECUTE format('CREATE ROLE %I LOGIN NOINHERIT', r);
        END IF;
    END LOOP;
END
$$;

REVOKE ALL ON DATABASE siem FROM PUBLIC;
GRANT CONNECT ON DATABASE siem TO siem_ingest, siem_engine, siem_api;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM siem_ingest, siem_engine, siem_api;
GRANT USAGE ON SCHEMA public TO siem_ingest, siem_engine, siem_api;

-- REVOKE na tabela também remove os privilégios por coluna.
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM siem_ingest, siem_engine, siem_api;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM siem_ingest, siem_engine, siem_api;

-- Colunas IDENTITY não pedem GRANT na sequência.

-- coletor
GRANT INSERT ON events, rejected_lines TO siem_ingest;
GRANT SELECT (request_id) ON events TO siem_ingest;  -- exigido pelo ON CONFLICT (request_id)
GRANT SELECT, INSERT, UPDATE ON checkpoints TO siem_ingest;

-- motor
GRANT SELECT ON events TO siem_engine;
GRANT SELECT, INSERT, UPDATE ON checkpoints TO siem_engine;
GRANT SELECT, INSERT ON alerts, incidents TO siem_engine;
GRANT UPDATE (last_seen, hit_count, last_event_id, incident_id, updated_at)
    ON alerts TO siem_engine;
GRANT UPDATE (last_seen, updated_at) ON incidents TO siem_engine;
GRANT INSERT ON alert_hits, incident_hits TO siem_engine;

-- painel: muda só a triagem, nunca o que foi detectado
GRANT SELECT ON events, alerts, incidents TO siem_api;
GRANT UPDATE (status, resolution, updated_at) ON alerts, incidents TO siem_api;
GRANT SELECT, INSERT ON audit_log TO siem_api;
