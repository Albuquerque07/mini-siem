"""Aplica as migrações pendentes (uma transação por arquivo) e depois db/roles.sql."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import psycopg
from psycopg import sql
from psycopg.rows import TupleRow

ROOT = Path(__file__).resolve().parent.parent
MIGRATIONS = ROOT / "db" / "migrations"
ROLES = ROOT / "db" / "roles.sql"

SERVICE_ROLES = {
    "siem_ingest": "SIEM_INGEST_PASSWORD",
    "siem_engine": "SIEM_ENGINE_PASSWORD",
    "siem_api": "SIEM_API_PASSWORD",
}

ADVISORY_LOCK_ID = 77_001


def admin_conninfo() -> str:
    return psycopg.conninfo.make_conninfo(
        host=os.environ.get("POSTGRES_HOST", "db"),
        dbname=os.environ.get("POSTGRES_DB", "siem"),
        user=os.environ["POSTGRES_USER"],
        password=os.environ["POSTGRES_PASSWORD"],
    )


def pending(conn: psycopg.Connection[TupleRow]) -> list[Path]:
    applied = {row[0] for row in conn.execute("SELECT version FROM schema_migrations")}
    files = sorted(MIGRATIONS.glob("[0-9][0-9][0-9]_*.sql"))
    return [f for f in files if f.stem not in applied]


def migrate(conn: psycopg.Connection[TupleRow]) -> None:
    with conn.transaction():
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            " version text PRIMARY KEY,"
            " applied_at timestamptz NOT NULL DEFAULT now())"
        )

    for path in pending(conn):
        print(f"aplicando {path.name}", flush=True)
        with conn.transaction():
            # bytes porque o psycopg tipa query como LiteralString
            conn.execute(path.read_text(encoding="utf-8").encode())
            conn.execute("INSERT INTO schema_migrations (version) VALUES (%s)", (path.stem,))

    print("aplicando roles.sql", flush=True)
    with conn.transaction():
        conn.execute(ROLES.read_text(encoding="utf-8").encode())
        for role, env in SERVICE_ROLES.items():
            password = os.environ.get(env, "")
            if not password:
                raise SystemExit(f"{env} vazio: rode 'make env' (ou complete o .env)")
            # ALTER ROLE não aceita parâmetro ($1), então o escape é no cliente
            conn.execute(
                sql.SQL("ALTER ROLE {} PASSWORD {}").format(
                    sql.Identifier(role), sql.Literal(password)
                )
            )


def main() -> int:
    with psycopg.connect(admin_conninfo(), autocommit=True) as conn:
        # evita dois migrate ao mesmo tempo; solta ao fechar a conexão
        conn.execute("SELECT pg_advisory_lock(%s)", (ADVISORY_LOCK_ID,))
        migrate(conn)
    print("migrações ok", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
