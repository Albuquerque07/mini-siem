"""O coletor reinicia sem perder nem duplicar eventos, contra o banco real."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import psycopg
import pytest
from psycopg import Cursor
from psycopg.rows import TupleRow

from siem.collector import Collector
from siem.store.ingest import Checkpoint, PostgresIngestStore
from tests.support.nginx import nginx_line

Conn = psycopg.Connection[TupleRow]
N = 30


class CrashBeforeCheckpoint(PostgresIngestStore):
    """Cai depois de inserir os eventos e antes de gravar o checkpoint."""

    def _save_checkpoint(self, cur: Cursor[TupleRow], name: str, cp: Checkpoint) -> None:
        raise RuntimeError("queda simulada")


@pytest.fixture
def log(tmp_path: Path) -> Path:
    path = tmp_path / "access.json"
    path.write_bytes(b"".join(nginx_line() for _ in range(N)))
    return path


@pytest.fixture
def request_ids(log: Path, admin: Conn) -> Iterator[list[str]]:
    ids = [json.loads(line)["request_id"] for line in log.read_bytes().splitlines()]
    yield ids
    admin.execute("DELETE FROM events WHERE request_id = ANY(%s)", (ids,))
    admin.execute("DELETE FROM checkpoints WHERE name = %s", (f"collector:{log}",))


def stored(admin: Conn, ids: list[str]) -> int:
    row = admin.execute("SELECT count(*) FROM events WHERE request_id = ANY(%s)", (ids,)).fetchone()
    assert row is not None
    return int(row[0])


def drain(collector: Collector) -> None:
    while collector.poll():
        pass


def test_crash_mid_transaction_leaves_nothing_behind(
    ingest: Conn, admin: Conn, log: Path, request_ids: list[str]
) -> None:
    with pytest.raises(RuntimeError):
        Collector(log, CrashBeforeCheckpoint(ingest)).poll()
    assert stored(admin, request_ids) == 0

    drain(Collector(log, PostgresIngestStore(ingest)))
    assert stored(admin, request_ids) == N


def test_restarts_never_lose_or_duplicate(
    ingest: Conn, admin: Conn, log: Path, request_ids: list[str]
) -> None:
    # Vários "reinícios": cada instância processa um lote pequeno e é descartada.
    while Collector(log, PostgresIngestStore(ingest), max_read=1000).poll():
        pass
    assert stored(admin, request_ids) == N


def test_lost_checkpoint_does_not_duplicate(
    ingest: Conn, admin: Conn, log: Path, request_ids: list[str]
) -> None:
    drain(Collector(log, PostgresIngestStore(ingest)))
    admin.execute("DELETE FROM checkpoints WHERE name = %s", (f"collector:{log}",))
    drain(Collector(log, PostgresIngestStore(ingest)))  # relê o arquivo inteiro
    assert stored(admin, request_ids) == N


def test_rejected_lines_keep_raw_bytes(ingest: Conn, admin: Conn, tmp_path: Path) -> None:
    path = tmp_path / "access.json"
    path.write_bytes(b"\xff\x00 lixo\n")
    try:
        drain(Collector(path, PostgresIngestStore(ingest)))
        row = admin.execute(
            "SELECT raw, byte_offset FROM rejected_lines WHERE source = %s", (str(path),)
        ).fetchone()
        assert row == (b"\xff\x00 lixo\n", 0)
    finally:
        admin.execute("DELETE FROM rejected_lines WHERE source = %s", (str(path),))
        admin.execute("DELETE FROM checkpoints WHERE name = %s", (f"collector:{path}",))
