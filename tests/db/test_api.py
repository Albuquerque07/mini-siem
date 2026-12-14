"""Rotas da API contra o banco real: autenticação, triagem com auditoria e saída segura."""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg.rows import TupleRow
from siem_api.app import Settings, create_app

Conn = psycopg.Connection[TupleRow]
USER, PASSWORD = "analista", "senha-de-teste"
XSS = "<script>alert(1)</script>"


@pytest.fixture
def client() -> Iterator[TestClient]:
    settings = Settings(
        conninfo=f"host={os.environ['POSTGRES_HOST']} dbname=siem user=siem_api",
        user=USER,
        password=PASSWORD,
        cookie_secure=False,
    )
    app = create_app(settings, os.environ["SIEM_API_PASSWORD"])
    with TestClient(app) as c:
        yield c


@pytest.fixture
def logged(client: TestClient) -> TestClient:
    assert (
        client.post("/api/login", json={"username": USER, "password": PASSWORD}).status_code == 200
    )
    return client


@pytest.mark.parametrize(
    "path", ["/api/me", "/api/alerts", "/api/incidents", "/api/events?source_ip=10.0.0.1"]
)
def test_routes_require_login(client: TestClient, path: str) -> None:
    assert client.get(path).status_code == 401
    client.cookies.set("siem_session", "forjado")
    assert client.get(path).status_code == 401


def test_login_cookie_is_httponly_and_samesite(client: TestClient, admin: Conn) -> None:
    resp = client.post("/api/login", json={"username": USER, "password": PASSWORD})
    cookie = resp.headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "samesite=strict" in cookie
    assert client.get("/api/me").json() == {"user": USER}

    client.post("/api/logout")
    assert client.get("/api/me").status_code == 401


def test_failed_login_is_audited(client: TestClient, admin: Conn) -> None:
    name = f"intruso-{uuid.uuid4().hex[:6]}"
    try:
        resp = client.post(
            "/api/login",
            json={"username": name, "password": "x"},
            headers={"x-forwarded-for": "203.0.113.7"},
        )
        assert resp.status_code == 401
        row = admin.execute(
            "SELECT action, source_ip FROM audit_log WHERE actor = %s", (name,)
        ).fetchone()
        # O IP vem da conexão; o cabeçalho é do cliente e não entra na auditoria.
        assert row == ("login_falha", None)
    finally:
        admin.execute("DELETE FROM audit_log WHERE actor = %s", (name,))


def test_script_in_user_agent_comes_back_as_text(
    logged: TestClient, admin: Conn, ip: str, event_id: int
) -> None:
    admin.execute("UPDATE events SET user_agent = %s WHERE id = %s", (XSS, event_id))
    resp = logged.get(f"/api/events?source_ip={ip}")
    assert resp.headers["content-type"] == "application/json"
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["content-security-policy"] == "default-src 'none'"
    assert resp.json()["items"][0]["user_agent"] == XSS


def test_alert_filters(logged: TestClient, ip: str, alert_id: int) -> None:
    body = logged.get(f"/api/alerts?source_ip={ip}&status=novo").json()
    assert [a["id"] for a in body["items"]] == [alert_id]
    assert logged.get("/api/alerts?source_ip=nao-e-ip").status_code == 422
    assert logged.get("/api/alerts?status=qualquer").status_code == 422


def test_triage_flow_is_audited(logged: TestClient, admin: Conn, alert_id: int) -> None:
    url = f"/api/alerts/{alert_id}"
    try:
        assert logged.patch(url, json={"status": "fechado"}).status_code == 422
        assert logged.patch(url, json={"status": "investigando"}).status_code == 200
        resp = logged.patch(url, json={"status": "fechado", "resolution": "vp"})
        assert resp.json() == {"old": "investigando", "new": "fechado/vp"}
        assert logged.patch(url, json={"status": "investigando"}).status_code == 409

        trail = admin.execute(
            "SELECT actor, old_value, new_value FROM audit_log"
            " WHERE entity = 'alert' AND entity_id = %s ORDER BY id",
            (alert_id,),
        ).fetchall()
        assert trail == [(USER, "novo", "investigando"), (USER, "investigando", "fechado/vp")]
    finally:
        admin.execute(
            "DELETE FROM audit_log WHERE entity = 'alert' AND entity_id = %s", (alert_id,)
        )


def test_incidents_are_paginated(logged: TestClient) -> None:
    body = logged.get("/api/incidents?limit=1").json()
    assert len(body["items"]) <= 1
    assert body["total"] >= len(body["items"])
    assert logged.get("/api/incidents?limit=0").status_code == 422


def test_unknown_alert_is_404(logged: TestClient) -> None:
    assert logged.get("/api/alerts/999999999").status_code == 404
    resp = logged.patch("/api/alerts/999999999", json={"status": "investigando"})
    assert resp.status_code == 404
