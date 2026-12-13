"""Cada usuário do banco falha ao tentar o que não pode.

Os casos de "pode" garantem que os de "não pode" falham por privilégio, e não por outro motivo.
"""

from __future__ import annotations

import uuid

import psycopg
import pytest
from psycopg import errors
from psycopg.rows import TupleRow

Conn = psycopg.Connection[TupleRow]

EVENT_INSERT = """
    INSERT INTO events (request_id, ts, source_ip, http_method, http_version,
        url_original, url_decoded, url_decoded2, url_path, status, response_bytes,
        duration_ms, user_agent, referer, original)
    VALUES (%s, now(), %s, 'GET', 'HTTP/1.1', '/', '/', '/', '/', 200, 0, 1, 'ua', '', '{}')
"""


def denied(conn: Conn, query: str, params: tuple[object, ...] = ()) -> None:
    with pytest.raises(errors.InsufficientPrivilege):
        conn.execute(query.encode(), params)


# --- siem_ingest (coletor) ---------------------------------------------------


def test_ingest_inserts_events_idempotently(ingest: Conn, admin: Conn, ip: str) -> None:
    rid = uuid.uuid4().hex
    try:
        ingest.execute(EVENT_INSERT.encode(), (rid, ip))
        ingest.execute((EVENT_INSERT + " ON CONFLICT (request_id) DO NOTHING").encode(), (rid, ip))
        count = admin.execute("SELECT count(*) FROM events WHERE request_id = %s", (rid,))
        assert count.fetchone() == (1,)
    finally:
        admin.execute("DELETE FROM events WHERE request_id = %s", (rid,))


def test_ingest_cannot_read_change_or_delete_events(ingest: Conn, event_id: int) -> None:
    ingest.execute("SELECT request_id FROM events WHERE request_id = %s", ("inexistente",))
    denied(ingest, "SELECT * FROM events")
    denied(ingest, "SELECT user_agent, original FROM events")
    denied(ingest, "UPDATE events SET status = 200 WHERE id = %s", (event_id,))
    denied(ingest, "DELETE FROM events WHERE id = %s", (event_id,))


def test_ingest_cannot_touch_alerts_or_audit(ingest: Conn) -> None:
    denied(ingest, "SELECT * FROM alerts")
    denied(ingest, "SELECT * FROM audit_log")


# --- siem_engine (motor) -----------------------------------------------------


def test_engine_reads_events_but_cannot_write_them(engine: Conn, ip: str, event_id: int) -> None:
    engine.execute("SELECT * FROM events WHERE id = %s", (event_id,))
    denied(engine, EVENT_INSERT, (uuid.uuid4().hex, ip))
    denied(engine, "DELETE FROM events WHERE id = %s", (event_id,))


def test_engine_updates_detection_columns_not_triage(engine: Conn, alert_id: int) -> None:
    engine.execute("UPDATE alerts SET hit_count = hit_count + 1 WHERE id = %s", (alert_id,))
    denied(
        engine,
        "UPDATE alerts SET status = 'fechado', resolution = 'fp' WHERE id = %s",
        (alert_id,),
    )
    denied(engine, "DELETE FROM alerts WHERE id = %s", (alert_id,))


# --- siem_api (painel) -------------------------------------------------------


def test_api_triages_but_cannot_rewrite_detection(api: Conn, alert_id: int) -> None:
    api.execute("UPDATE alerts SET status = 'investigando' WHERE id = %s", (alert_id,))
    denied(api, "UPDATE alerts SET rule_id = 'R99' WHERE id = %s", (alert_id,))
    denied(api, "UPDATE alerts SET hit_count = 1 WHERE id = %s", (alert_id,))
    denied(api, "DELETE FROM alerts WHERE id = %s", (alert_id,))


def test_api_cannot_write_events_or_read_checkpoints(api: Conn, ip: str) -> None:
    denied(api, EVENT_INSERT, (uuid.uuid4().hex, ip))
    denied(api, "SELECT * FROM checkpoints")


def test_audit_log_is_append_only(api: Conn, admin: Conn) -> None:
    actor = f"teste-{uuid.uuid4().hex[:8]}"
    try:
        api.execute("INSERT INTO audit_log (actor, action) VALUES (%s, 'login_ok')", (actor,))
        denied(api, "UPDATE audit_log SET action = 'nada' WHERE actor = %s", (actor,))
        denied(api, "DELETE FROM audit_log WHERE actor = %s", (actor,))
    finally:
        admin.execute("DELETE FROM audit_log WHERE actor = %s", (actor,))


# --- todos -------------------------------------------------------------------


@pytest.mark.parametrize("role", ["ingest", "engine", "api"])
def test_no_service_can_create_objects(role: str, request: pytest.FixtureRequest) -> None:
    conn: Conn = request.getfixturevalue(role)
    denied(conn, "CREATE TABLE intrusa (x int)")


def test_checkpoints_are_isolated_per_role(ingest: Conn, engine: Conn, admin: Conn) -> None:
    name = f"collector:teste-{uuid.uuid4().hex[:8]}"
    try:
        ingest.execute("INSERT INTO checkpoints (name, position) VALUES (%s, 10)", (name,))
        # RLS esconde a linha: sem erro, só não acha nada
        found = engine.execute("SELECT * FROM checkpoints WHERE name = %s", (name,))
        assert found.fetchall() == []
        changed = engine.execute("UPDATE checkpoints SET position = 0 WHERE name = %s", (name,))
        assert changed.rowcount == 0
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            engine.execute(
                "INSERT INTO checkpoints (name, owner, position) VALUES (%s, 'siem_ingest', 0)",
                (name + "-falso",),
            )
        pos = admin.execute("SELECT position FROM checkpoints WHERE name = %s", (name,))
        assert pos.fetchone() == (10,)
    finally:
        admin.execute("DELETE FROM checkpoints WHERE name LIKE %s", (name + "%",))
