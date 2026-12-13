"""Gravação do coletor: eventos, rejeitados e checkpoint na mesma transação."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from psycopg import Cursor
from psycopg.rows import TupleRow

from siem.normalize import Event
from siem.store.db import Connection


@dataclass(frozen=True, slots=True)
class Checkpoint:
    position: int
    file_size: int


@dataclass(frozen=True, slots=True)
class Rejected:
    offset: int
    raw: bytes
    reason: str


class IngestStore(Protocol):
    def load_checkpoint(self, name: str) -> Checkpoint | None: ...

    def commit_batch(
        self,
        name: str,
        source: str,
        events: Sequence[Event],
        rejected: Sequence[Rejected],
        checkpoint: Checkpoint,
    ) -> None: ...


INSERT_EVENT = """
    INSERT INTO events (request_id, ts, source_ip, http_method, http_version, url_original,
        url_decoded, url_decoded2, url_path, status, response_bytes, duration_ms,
        user_agent, referer, original)
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
    ON CONFLICT (request_id) DO NOTHING
"""

INSERT_REJECTED = """
    INSERT INTO rejected_lines (source, byte_offset, raw, reason) VALUES (%s, %s, %s, %s)
"""

UPSERT_CHECKPOINT = """
    INSERT INTO checkpoints (name, position, file_size) VALUES (%s, %s, %s)
    ON CONFLICT (name) DO UPDATE
    SET position = excluded.position, file_size = excluded.file_size, updated_at = now()
"""


class PostgresIngestStore:
    def __init__(self, conn: Connection) -> None:
        self._conn = conn

    def load_checkpoint(self, name: str) -> Checkpoint | None:
        row = self._conn.execute(
            "SELECT position, file_size FROM checkpoints WHERE name = %s", (name,)
        ).fetchone()
        return Checkpoint(row[0], row[1] or 0) if row else None

    def commit_batch(
        self,
        name: str,
        source: str,
        events: Sequence[Event],
        rejected: Sequence[Rejected],
        checkpoint: Checkpoint,
    ) -> None:
        with self._conn.transaction(), self._conn.cursor() as cur:
            if events:
                cur.executemany(INSERT_EVENT, [_event_row(e) for e in events])
            if rejected:
                cur.executemany(
                    INSERT_REJECTED, [(source, r.offset, r.raw, r.reason) for r in rejected]
                )
            self._save_checkpoint(cur, name, checkpoint)

    def _save_checkpoint(self, cur: Cursor[TupleRow], name: str, cp: Checkpoint) -> None:
        cur.execute(UPSERT_CHECKPOINT, (name, cp.position, cp.file_size))


def _event_row(e: Event) -> tuple[object, ...]:
    return (
        e.request_id,
        e.ts,
        e.source_ip,
        e.http_method,
        e.http_version,
        e.url_original,
        e.url_decoded,
        e.url_decoded2,
        e.url_path,
        e.status,
        e.response_bytes,
        e.duration_ms,
        e.user_agent,
        e.referer,
        e.original,
    )
