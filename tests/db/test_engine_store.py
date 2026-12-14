"""Deduplicação de alertas e abertura de incidentes, contra o banco real."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path

import psycopg
import pytest
from psycopg.rows import TupleRow

from siem.engine.model import Hit, IncidentHit
from siem.engine.rules import Ruleset, load_rules
from siem.store.engine import PostgresEngineStore

Conn = psycopg.Connection[TupleRow]
RULES: Ruleset = load_rules(Path(__file__).resolve().parents[2] / "rules")


@pytest.fixture
def store(engine: Conn, admin: Conn) -> Iterator[PostgresEngineStore]:
    before = admin.execute("SELECT position FROM checkpoints WHERE name = 'engine'").fetchone()
    yield PostgresEngineStore(engine)
    if before is None:
        admin.execute("DELETE FROM checkpoints WHERE name = 'engine'")
    else:
        admin.execute("UPDATE checkpoints SET position = %s WHERE name = 'engine'", before)


def ts_of(admin: Conn, event_id: int) -> datetime:
    row = admin.execute("SELECT ts FROM events WHERE id = %s", (event_id,)).fetchone()
    assert row is not None
    ts: datetime = row[0]
    return ts


def test_repeated_hits_become_one_alert(
    store: PostgresEngineStore, admin: Conn, ip: str, event_id: int
) -> None:
    ts = ts_of(admin, event_id)
    r03 = RULES.get("R03")
    hits = [(Hit("R03", ip, ts + timedelta(seconds=i), event_id), r03) for i in range(3)]
    store.commit(event_id, hits, [])
    rows = admin.execute(
        "SELECT hit_count, last_seen - first_seen FROM alerts WHERE source_ip = %s", (ip,)
    ).fetchall()
    assert rows == [(3, timedelta(seconds=2))]


def test_incident_links_open_alerts(
    store: PostgresEngineStore, admin: Conn, ip: str, event_id: int
) -> None:
    ts = ts_of(admin, event_id)
    c02 = RULES.correlations[0]
    hits = [
        (Hit("R06", ip, ts, event_id), RULES.get("R06")),
        (Hit("R03", ip, ts, event_id), RULES.get("R03")),
    ]
    store.commit(event_id, hits, [(IncidentHit("C02", ip, ts), c02)])
    rows = admin.execute(
        "SELECT a.rule_id, i.correlation_id FROM alerts a JOIN incidents i ON i.id = a.incident_id"
        " WHERE a.source_ip = %s ORDER BY a.rule_id",
        (ip,),
    ).fetchall()
    assert rows == [("R03", "C02"), ("R06", "C02")]


def test_closed_alert_is_not_reused(
    store: PostgresEngineStore, admin: Conn, ip: str, event_id: int
) -> None:
    ts = ts_of(admin, event_id)
    hit = [(Hit("R06", ip, ts, event_id), RULES.get("R06"))]
    store.commit(event_id, hit, [])
    admin.execute(
        "UPDATE alerts SET status = 'fechado', resolution = 'vp' WHERE source_ip = %s", (ip,)
    )
    store.commit(event_id, hit, [])
    count = admin.execute("SELECT count(*) FROM alerts WHERE source_ip = %s", (ip,)).fetchone()
    assert count == (2,)
