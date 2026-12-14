"""API de triagem do painel.

Sem `from __future__ import annotations`: o FastAPI lê as anotações em tempo de execução,
e os tipos Db e User, definidos dentro de create_app, precisam estar resolvidos.
"""

import ipaddress
import os
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Annotated, Any, Literal

from fastapi import Cookie, Depends, FastAPI, HTTPException, Query, Request, Response
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool
from pydantic import BaseModel, Field

from siem_api import queries
from siem_api.auth import Auth

COOKIE = "siem_session"

Status = Literal["novo", "investigando", "fechado"]
TRANSITIONS: dict[str, set[str]] = {
    "novo": {"investigando", "fechado"},
    "investigando": {"fechado"},
    "fechado": set(),
}


@dataclass(frozen=True)
class Settings:
    conninfo: str
    user: str
    password: str
    cookie_secure: bool

    @classmethod
    def from_env(cls) -> "Settings":
        conninfo = (
            f"host={os.environ.get('POSTGRES_HOST', 'db')} "
            f"dbname={os.environ.get('POSTGRES_DB', 'siem')} user=siem_api"
        )
        return cls(
            conninfo=conninfo,
            user=os.environ["DASHBOARD_USER"],
            password=os.environ["DASHBOARD_PASSWORD"],
            cookie_secure=os.environ.get("COOKIE_SECURE", "false") == "true",
        )


class Login(BaseModel):
    username: str = Field(max_length=200)
    password: str = Field(max_length=200)


class StatusChange(BaseModel):
    status: Status
    resolution: Literal["vp", "fp"] | None = None


def create_app(settings: Settings, db_password: str) -> FastAPI:
    auth = Auth.from_password(settings.user, settings.password)
    pool = ConnectionPool(
        settings.conninfo,
        connection_class=queries.Conn,
        kwargs={"password": db_password, "autocommit": True, "row_factory": dict_row},
        min_size=1,
        max_size=5,
        open=False,
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        pool.open(wait=True)
        yield
        pool.close()

    app = FastAPI(title="mini-siem", lifespan=lifespan, docs_url=None, redoc_url=None)

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Callable[..., Any]) -> Response:
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = "default-src 'none'"
        response.headers["Cache-Control"] = "no-store"
        return response

    def conn() -> Iterator[queries.Conn]:
        with pool.connection() as c:
            yield c

    def client_ip(request: Request) -> str | None:
        # O IP da conexão (o contêiner do painel), não o X-Forwarded-For: o Next.js repassa
        # o cabeçalho que o navegador mandar, então ele forjaria o IP da auditoria.
        candidate = request.client.host if request.client else ""
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:  # o TestClient usa "testclient"
            return None

    def current_user(siem_session: Annotated[str | None, Cookie()] = None) -> str:
        user = auth.session_user(siem_session)
        if user is None:
            raise HTTPException(401, "não autenticado")
        return user

    Db = Annotated[queries.Conn, Depends(conn)]
    User = Annotated[str, Depends(current_user)]

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/api/login")
    def login(body: Login, request: Request, response: Response, db: Db) -> dict[str, str]:
        ip = client_ip(request)
        result = auth.attempt(body.username, body.password)
        if result == "bloqueado":
            raise HTTPException(429, "muitas tentativas; aguarde alguns minutos")
        if result == "falha":
            queries.audit(db, body.username[:100], "login_falha", ip)
            raise HTTPException(401, "usuário ou senha inválidos")
        queries.audit(db, body.username, "login_ok", ip)
        response.set_cookie(
            COOKIE,
            auth.open_session(),
            httponly=True,
            samesite="strict",
            secure=settings.cookie_secure,
            max_age=8 * 3600,
            path="/",
        )
        return {"user": body.username}

    @app.post("/api/logout")
    def logout(
        response: Response, siem_session: Annotated[str | None, Cookie()] = None
    ) -> dict[str, bool]:
        auth.close_session(siem_session)
        response.delete_cookie(COOKIE, path="/")
        return {"ok": True}

    @app.get("/api/me")
    def me(user: User) -> dict[str, str]:
        return {"user": user}

    @app.get("/api/alerts")
    def alerts(
        _: User,
        db: Db,
        status: Status | None = None,
        rule_id: Annotated[str | None, Query(max_length=10)] = None,
        severity: Annotated[str | None, Query(max_length=10)] = None,
        source_ip: Annotated[str | None, Query(max_length=45)] = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> dict[str, Any]:
        _check_ip(source_ip)
        filters = {
            "status": status or "",
            "rule_id": rule_id or "",
            "severity": severity or "",
            "source_ip": source_ip or "",
        }
        rows, total = queries.list_alerts(db, filters, limit, offset)
        return {"items": rows, "total": total}

    @app.get("/api/alerts/{alert_id}")
    def alert(alert_id: int, _: User, db: Db) -> Any:
        row = queries.get_alert(db, alert_id)
        if row is None:
            raise HTTPException(404, "alerta não encontrado")
        return row

    @app.get("/api/incidents")
    def incidents(
        _: User,
        db: Db,
        status: Status | None = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> dict[str, Any]:
        rows, total = queries.list_incidents(db, status, limit, offset)
        return {"items": rows, "total": total}

    @app.get("/api/incidents/{incident_id}")
    def incident(incident_id: int, _: User, db: Db) -> Any:
        row = queries.get_incident(db, incident_id)
        if row is None:
            raise HTTPException(404, "incidente não encontrado")
        return {**row, "alerts": queries.incident_alerts(db, incident_id)}

    @app.get("/api/events")
    def events(
        _: User,
        db: Db,
        source_ip: Annotated[str, Query(max_length=45)],
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
    ) -> dict[str, Any]:
        _check_ip(source_ip)
        return {"items": queries.events_by_ip(db, source_ip, limit)}

    def patch(
        table: str,
        entity: str,
        entity_id: int,
        body: StatusChange,
        user: str,
        ip: str | None,
        db: queries.Conn,
    ) -> dict[str, str]:
        if (body.status == "fechado") != (body.resolution is not None):
            raise HTTPException(422, "fechar exige veredito (vp/fp), e só fechar aceita veredito")
        try:
            changed = queries.change_status(
                db, table, entity, entity_id, body.status, body.resolution, TRANSITIONS, user, ip
            )
        except queries.InvalidTransition as err:
            raise HTTPException(409, f"transição inválida: {err.current} → {body.status}") from None
        if changed is None:
            raise HTTPException(404, f"{entity} não encontrado")
        return {"old": changed[0], "new": changed[1]}

    @app.patch("/api/alerts/{alert_id}")
    def patch_alert(
        alert_id: int, body: StatusChange, request: Request, user: User, db: Db
    ) -> dict[str, str]:
        return patch("alerts", "alert", alert_id, body, user, client_ip(request), db)

    @app.patch("/api/incidents/{incident_id}")
    def patch_incident(
        incident_id: int, body: StatusChange, request: Request, user: User, db: Db
    ) -> dict[str, str]:
        return patch("incidents", "incident", incident_id, body, user, client_ip(request), db)

    return app


def _check_ip(value: str | None) -> None:
    if value:
        try:
            ipaddress.ip_address(value)
        except ValueError:
            raise HTTPException(422, "source_ip inválido") from None


def app_from_env() -> FastAPI:
    return create_app(Settings.from_env(), os.environ["SIEM_API_PASSWORD"])
