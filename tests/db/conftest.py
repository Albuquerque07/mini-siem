"""Fixtures dos testes de banco. Só rodam com `make test-db`; fora dele são pulados."""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator

import psycopg
import pytest
from psycopg.rows import TupleRow

ROLE_PASSWORDS = {
    "siem_ingest": "SIEM_INGEST_PASSWORD",
    "siem_engine": "SIEM_ENGINE_PASSWORD",
    "siem_api": "SIEM_API_PASSWORD",
}

Conn = psycopg.Connection[TupleRow]


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    if os.environ.get("POSTGRES_HOST"):
        return
    skip = pytest.mark.skip(reason="sem banco: rode 'make test-db'")
    for item in items:
        if "tests/db/" in item.path.as_posix():
            item.add_marker(skip)


def connect(user: str, password: str) -> Conn:
    return psycopg.connect(
        host=os.environ["POSTGRES_HOST"],
        dbname=os.environ.get("POSTGRES_DB", "siem"),
        user=user,
        password=password,
        autocommit=True,
    )


@pytest.fixture
def admin() -> Iterator[Conn]:
    with connect(os.environ["POSTGRES_USER"], os.environ["POSTGRES_PASSWORD"]) as conn:
        yield conn


def _role(name: str) -> Iterator[Conn]:
    with connect(name, os.environ[ROLE_PASSWORDS[name]]) as conn:
        yield conn


@pytest.fixture
def ingest() -> Iterator[Conn]:
    yield from _role("siem_ingest")


@pytest.fixture
def engine() -> Iterator[Conn]:
    yield from _role("siem_engine")


@pytest.fixture
def api() -> Iterator[Conn]:
    yield from _role("siem_api")


@pytest.fixture
def ip() -> str:
    """IP de documentação (RFC 5737), um por teste."""
    n = uuid.uuid4().int
    return f"198.51.{n % 250}.{(n >> 8) % 250 + 1}"


@pytest.fixture
def event_id(admin: Conn, ip: str) -> Iterator[int]:
    row = admin.execute(
        """
        INSERT INTO events (request_id, ts, source_ip, http_method, http_version,
            url_original, url_decoded, url_decoded2, url_path, status, response_bytes,
            duration_ms, user_agent, referer, original)
        VALUES (%s, now(), %s, 'GET', 'HTTP/1.1', '/', '/', '/', '/', 200, 0, 1, 'ua', '', '{}')
        RETURNING id
        """,
        (uuid.uuid4().hex, ip),
    ).fetchone()
    assert row is not None
    yield int(row[0])
    admin.execute(
        "DELETE FROM alert_hits WHERE alert_id IN (SELECT id FROM alerts WHERE source_ip = %s)",
        (ip,),
    )
    admin.execute(
        "DELETE FROM incident_hits"
        " WHERE incident_id IN (SELECT id FROM incidents WHERE source_ip = %s)",
        (ip,),
    )
    admin.execute("DELETE FROM alerts WHERE source_ip = %s", (ip,))
    admin.execute("DELETE FROM incidents WHERE source_ip = %s", (ip,))
    admin.execute("DELETE FROM events WHERE source_ip = %s", (ip,))


@pytest.fixture
def alert_id(admin: Conn, ip: str, event_id: int) -> int:
    row = admin.execute(
        """
        INSERT INTO alerts (rule_id, rule_name, severity, mitre_technique, source_ip,
            first_seen, last_seen, first_event_id, last_event_id)
        VALUES ('R03', 'teste', 'alta', 'T1110.001', %s, now(), now(), %s, %s)
        RETURNING id
        """,
        (ip, event_id, event_id),
    ).fetchone()
    assert row is not None
    return int(row[0])
