"""Leitura de eventos e gravação de alertas e incidentes pelo motor (siem_engine)."""

from __future__ import annotations

from datetime import datetime, timedelta

from psycopg import Cursor
from psycopg.rows import TupleRow

from siem.engine.model import EngineEvent, Hit, IncidentHit
from siem.engine.rules import PatternRule, SequenceRule, ThresholdRule
from siem.store.db import Connection

CHECKPOINT = "engine"

EVENT_COLUMNS = """
    id, ts, host(source_ip), http_method, url_path, url_original, url_decoded,
    url_decoded2, status, user_agent
"""

# Atualiza o aberto e só insere se não houver um. Com INSERT ... ON CONFLICT DO UPDATE,
# cada atualização gastaria um valor da IDENTITY, e os ids no painel pulariam (1, 175...).
# Sem corrida: só o motor insere, e há um único motor.
UPDATE_ALERT = """
    UPDATE alerts
    SET hit_count = hit_count + 1,
        last_seen = GREATEST(last_seen, %(ts)s),
        last_event_id = %(event_id)s,
        updated_at = now()
    WHERE rule_id = %(rule_id)s AND source_ip = %(ip)s AND status <> 'fechado'
    RETURNING id
"""

INSERT_ALERT = """
    INSERT INTO alerts (rule_id, rule_name, severity, mitre_technique, source_ip,
        first_seen, last_seen, first_event_id, last_event_id)
    VALUES (%(rule_id)s, %(name)s, %(severity)s, %(mitre)s, %(ip)s,
        %(ts)s, %(ts)s, %(event_id)s, %(event_id)s)
    RETURNING id
"""

UPDATE_INCIDENT = """
    UPDATE incidents SET last_seen = GREATEST(last_seen, %(ts)s), updated_at = now()
    WHERE correlation_id = %(id)s AND source_ip = %(ip)s AND status <> 'fechado'
    RETURNING id
"""

INSERT_INCIDENT = """
    INSERT INTO incidents (correlation_id, title, severity, mitre_techniques, source_ip,
        first_seen, last_seen)
    VALUES (%(id)s, %(name)s, %(severity)s, %(mitre)s, %(ip)s, %(ts)s, %(ts)s)
    RETURNING id
"""

# Fechar um incidente não fecha os alertas dele: um alerta ainda aberto, preso a um
# incidente fechado, passa para o incidente aberto agora.
LINK_ALERTS = """
    UPDATE alerts SET incident_id = %(incident)s, updated_at = now()
    WHERE source_ip = %(ip)s AND rule_id = ANY(%(rules)s) AND status <> 'fechado'
      AND (incident_id IS NULL OR EXISTS (
          SELECT 1 FROM incidents i WHERE i.id = alerts.incident_id AND i.status = 'fechado'))
"""

# Os alertas e incidentes guardam só o agregado (hit_count, last_seen); cada disparo
# fica aqui, para saber quando ele aconteceu.
INSERT_ALERT_HIT = """
    INSERT INTO alert_hits (alert_id, event_id, ts) VALUES (%s, %s, %s)
"""

INSERT_INCIDENT_HIT = """
    INSERT INTO incident_hits (incident_id, event_id, ts) VALUES (%s, %s, %s)
"""


def _event(row: TupleRow) -> EngineEvent:
    return EngineEvent(*row)


class PostgresEngineStore:
    def __init__(self, conn: Connection) -> None:
        self._conn = conn

    def load_checkpoint(self) -> int:
        row = self._conn.execute(
            "SELECT position FROM checkpoints WHERE name = %s", (CHECKPOINT,)
        ).fetchone()
        return int(row[0]) if row else 0

    def fetch_events(self, after_id: int, limit: int) -> list[EngineEvent]:
        # Ordem por id funciona porque há um único coletor gravando em transações
        # sequenciais: um id menor nunca aparece depois de um maior já lido.
        rows = self._conn.execute(
            f"SELECT {EVENT_COLUMNS} FROM events WHERE id > %s ORDER BY id LIMIT %s",  # noqa: S608
            (after_id, limit),
        ).fetchall()
        return [_event(r) for r in rows]

    def warmup_events(self, upto_id: int, span: timedelta) -> list[EngineEvent]:
        """Eventos recentes já avaliados, para reconstruir as janelas após reinício."""
        rows = self._conn.execute(
            f"""
            SELECT {EVENT_COLUMNS} FROM events
            WHERE id <= %(id)s
              AND ts >= (SELECT ts FROM events WHERE id = %(id)s) - %(span)s
            ORDER BY id
            """,  # noqa: S608
            {"id": upto_id, "span": span},
        ).fetchall()
        return [_event(r) for r in rows]

    def recent_alerts(self, rule_ids: set[str], since: datetime) -> list[tuple[str, str, datetime]]:
        rows = self._conn.execute(
            "SELECT rule_id, host(source_ip), last_seen FROM alerts"
            " WHERE rule_id = ANY(%s) AND last_seen >= %s",
            (sorted(rule_ids), since),
        ).fetchall()
        return [(r[0], r[1], r[2]) for r in rows]

    def commit(
        self,
        last_event_id: int,
        hits: list[tuple[Hit, ThresholdRule | PatternRule]],
        incidents: list[tuple[IncidentHit, SequenceRule]],
    ) -> None:
        """Alertas, incidentes e checkpoint numa transação, como no coletor."""
        with self._conn.transaction(), self._conn.cursor() as cur:
            for hit, rule in hits:
                alert_id = _update_or_insert(
                    cur,
                    UPDATE_ALERT,
                    INSERT_ALERT,
                    {
                        "rule_id": rule.id,
                        "name": rule.name,
                        "severity": rule.severity,
                        "mitre": rule.mitre,
                        "ip": hit.source_ip,
                        "ts": hit.ts,
                        "event_id": hit.event_id,
                    },
                )
                cur.execute(INSERT_ALERT_HIT, (alert_id, hit.event_id, hit.ts))
            for inc, corr in incidents:
                self._incident(cur, inc, corr)
            cur.execute(
                "INSERT INTO checkpoints (name, position) VALUES (%s, %s)"
                " ON CONFLICT (name) DO UPDATE SET position = excluded.position,"
                " updated_at = now()",
                (CHECKPOINT, last_event_id),
            )

    def _incident(self, cur: Cursor[TupleRow], inc: IncidentHit, corr: SequenceRule) -> None:
        incident_id = _update_or_insert(
            cur,
            UPDATE_INCIDENT,
            INSERT_INCIDENT,
            {
                "id": corr.id,
                "name": corr.name,
                "severity": corr.severity,
                "mitre": list(corr.mitre),
                "ip": inc.source_ip,
                "ts": inc.ts,
            },
        )
        cur.execute(INSERT_INCIDENT_HIT, (incident_id, inc.event_id, inc.ts))
        cur.execute(
            LINK_ALERTS,
            {"incident": incident_id, "ip": inc.source_ip, "rules": sorted(corr.first | corr.then)},
        )


def _update_or_insert(
    cur: Cursor[TupleRow], update: str, insert: str, params: dict[str, object]
) -> int:
    row = cur.execute(update.encode(), params).fetchone()
    if row is None:
        row = cur.execute(insert.encode(), params).fetchone()
    if row is None:  # INSERT ... RETURNING sempre devolve a linha
        raise RuntimeError("insert sem retorno")
    return int(row[0])
