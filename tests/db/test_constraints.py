"""Restrições do esquema que o resto do sistema assume como garantidas."""

from __future__ import annotations

import psycopg
import pytest
from psycopg import errors
from psycopg.rows import TupleRow

Conn = psycopg.Connection[TupleRow]

NEW_ALERT = """
    INSERT INTO alerts (rule_id, rule_name, severity, mitre_technique, source_ip,
        first_seen, last_seen, first_event_id, last_event_id)
    VALUES ('R03', 'teste', 'alta', 'T1110.001', %s, now(), now(), %s, %s)
"""


def test_only_one_open_alert_per_rule_and_ip(
    admin: Conn, ip: str, event_id: int, alert_id: int
) -> None:
    with pytest.raises(errors.UniqueViolation):
        admin.execute(NEW_ALERT, (ip, event_id, event_id))
    # Fechado o primeiro, o mesmo IP pode abrir outro alerta da mesma regra.
    admin.execute(
        "UPDATE alerts SET status = 'fechado', resolution = 'vp' WHERE id = %s", (alert_id,)
    )
    admin.execute(NEW_ALERT, (ip, event_id, event_id))


def test_closing_requires_verdict(admin: Conn, alert_id: int) -> None:
    with pytest.raises(errors.CheckViolation):
        admin.execute("UPDATE alerts SET status = 'fechado' WHERE id = %s", (alert_id,))
    with pytest.raises(errors.CheckViolation):
        admin.execute("UPDATE alerts SET resolution = 'vp' WHERE id = %s", (alert_id,))


def test_invalid_mitre_technique_is_rejected(admin: Conn, ip: str, event_id: int) -> None:
    with pytest.raises(errors.CheckViolation):
        admin.execute(NEW_ALERT.replace("'T1110.001'", "'força bruta'"), (ip, event_id, event_id))
