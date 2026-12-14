"""SQL da API. Todo valor vem por parâmetro; os filtros só escolhem entre trechos fixos."""

from __future__ import annotations

from typing import Any

from psycopg import Connection
from psycopg.rows import DictRow

ALERT_COLUMNS = """
    id, rule_id, rule_name, severity, mitre_technique, host(source_ip) AS source_ip,
    first_seen, last_seen, hit_count, first_event_id, last_event_id, incident_id,
    status, resolution, updated_at
"""

INCIDENT_COLUMNS = """
    id, correlation_id, title, severity, mitre_techniques, host(source_ip) AS source_ip,
    first_seen, last_seen, status, resolution, updated_at
"""

EVENT_COLUMNS = """
    id, ts, host(source_ip) AS source_ip, http_method, url_original, url_decoded2,
    status, response_bytes, user_agent, referer
"""

ALERT_FILTERS = {
    "status": "status = %(status)s",
    "rule_id": "rule_id = %(rule_id)s",
    "severity": "severity = %(severity)s",
    "source_ip": "source_ip = %(source_ip)s::inet",
}

Conn = Connection[DictRow]


class InvalidTransition(Exception):
    def __init__(self, current: str) -> None:
        super().__init__(current)
        self.current = current


def list_alerts(
    conn: Conn, filters: dict[str, str], limit: int, offset: int
) -> tuple[list[DictRow], int]:
    active = {k: v for k, v in filters.items() if v and k in ALERT_FILTERS}
    where = " AND ".join(ALERT_FILTERS[k] for k in active) or "TRUE"
    params: dict[str, Any] = {**active, "limit": limit, "offset": offset}
    rows = conn.execute(
        f"SELECT {ALERT_COLUMNS} FROM alerts WHERE {where}"  # noqa: S608
        " ORDER BY last_seen DESC, id DESC LIMIT %(limit)s OFFSET %(offset)s",
        params,
    ).fetchall()
    total = conn.execute(f"SELECT count(*) AS n FROM alerts WHERE {where}", params).fetchone()  # noqa: S608
    return rows, int(total["n"]) if total else 0


def get_alert(conn: Conn, alert_id: int) -> DictRow | None:
    return conn.execute(
        f"SELECT {ALERT_COLUMNS} FROM alerts WHERE id = %s",  # noqa: S608
        (alert_id,),
    ).fetchone()


def list_incidents(
    conn: Conn, status: str | None, limit: int, offset: int
) -> tuple[list[DictRow], int]:
    where = "status = %(status)s" if status else "TRUE"
    params = {"status": status, "limit": limit, "offset": offset}
    rows = conn.execute(
        f"SELECT {INCIDENT_COLUMNS} FROM incidents WHERE {where}"  # noqa: S608
        " ORDER BY last_seen DESC, id DESC LIMIT %(limit)s OFFSET %(offset)s",
        params,
    ).fetchall()
    total = conn.execute(f"SELECT count(*) AS n FROM incidents WHERE {where}", params).fetchone()  # noqa: S608
    return rows, int(total["n"]) if total else 0


def get_incident(conn: Conn, incident_id: int) -> DictRow | None:
    return conn.execute(
        f"SELECT {INCIDENT_COLUMNS} FROM incidents WHERE id = %s",  # noqa: S608
        (incident_id,),
    ).fetchone()


def incident_alerts(conn: Conn, incident_id: int) -> list[DictRow]:
    return conn.execute(
        f"SELECT {ALERT_COLUMNS} FROM alerts WHERE incident_id = %s ORDER BY first_seen",  # noqa: S608
        (incident_id,),
    ).fetchall()


def events_by_ip(conn: Conn, ip: str, limit: int) -> list[DictRow]:
    return conn.execute(
        f"SELECT {EVENT_COLUMNS} FROM events WHERE source_ip = %s::inet"  # noqa: S608
        " ORDER BY ts DESC, id DESC LIMIT %s",
        (ip, limit),
    ).fetchall()


def change_status(
    conn: Conn,
    table: str,
    entity: str,
    entity_id: int,
    status: str,
    resolution: str | None,
    allowed: dict[str, set[str]],
    actor: str,
    client_ip: str | None,
) -> tuple[str, str] | None:
    """Muda o status e registra a auditoria na mesma transação. Devolve (antes, depois).

    A transição é validada com a linha travada (FOR UPDATE): duas abas mudando o mesmo
    alerta ao mesmo tempo não conseguem pular etapas.
    """
    if table not in ("alerts", "incidents"):
        raise ValueError(table)
    with conn.transaction():
        row = conn.execute(
            f"SELECT status FROM {table} WHERE id = %s FOR UPDATE",  # noqa: S608
            (entity_id,),
        ).fetchone()
        if row is None:
            return None
        old = str(row["status"])
        if status not in allowed[old]:
            raise InvalidTransition(old)
        conn.execute(
            f"UPDATE {table} SET status = %s, resolution = %s, updated_at = now()"  # noqa: S608
            " WHERE id = %s",
            (status, resolution, entity_id),
        )
        new = f"{status}/{resolution}" if resolution else status
        conn.execute(
            "INSERT INTO audit_log (actor, action, entity, entity_id, old_value, new_value,"
            " source_ip) VALUES (%s, 'status_alterado', %s, %s, %s, %s, %s)",
            (actor, entity, entity_id, old, new, client_ip),
        )
        return old, new


def audit(conn: Conn, actor: str, action: str, client_ip: str | None) -> None:
    conn.execute(
        "INSERT INTO audit_log (actor, action, source_ip) VALUES (%s, %s, %s)",
        (actor, action, client_ip),
    )
