"""Conexão com o banco a partir do ambiente (ver x-siem-db no docker-compose.yml)."""

from __future__ import annotations

import os

import psycopg
from psycopg.rows import TupleRow

Connection = psycopg.Connection[TupleRow]


def connect(user: str, password_env: str) -> Connection:
    return psycopg.connect(
        host=os.environ.get("POSTGRES_HOST", "db"),
        dbname=os.environ.get("POSTGRES_DB", "siem"),
        user=user,
        password=os.environ[password_env],
        application_name=user,
        autocommit=True,
    )
