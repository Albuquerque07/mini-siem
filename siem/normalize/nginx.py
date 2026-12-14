"""Linha JSON do nginx (lab/nginx/nginx.conf) → evento ECS."""

from __future__ import annotations

import ipaddress
import json
import math
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from typing import Any
from urllib.parse import unquote_plus

REQUEST_ID = re.compile(r"^[0-9a-f]{32}$")
# Limites das colunas: valor maior derrubaria o coletor no INSERT, em loop.
MAX_DURATION_MS = 2**31 - 1  # events.duration_ms é integer
MAX_BIGINT = 2**63 - 1


class InvalidLine(ValueError):
    """Linha que não vira evento; a mensagem vai para rejected_lines.reason."""


@dataclass(frozen=True, slots=True)
class Event:
    request_id: str
    ts: datetime
    source_ip: str
    http_method: str
    http_version: str
    url_original: str
    url_decoded: str
    url_decoded2: str
    url_path: str
    status: int
    response_bytes: int
    duration_ms: int
    user_agent: str
    referer: str
    original: str

    def to_ecs(self) -> dict[str, Any]:
        return {
            "@timestamp": self.ts.isoformat().replace("+00:00", "Z"),
            "event": {"original": self.original},
            "source": {"ip": self.source_ip},
            "http": {
                "version": self.http_version,
                "request": {
                    "id": self.request_id,
                    "method": self.http_method,
                    "referrer": self.referer,
                },
                "response": {"status_code": self.status, "body": {"bytes": self.response_bytes}},
            },
            "url": {"original": self.url_original, "path": self.url_path},
            "user_agent": {"original": self.user_agent},
        }


def parse_line(raw: bytes) -> Event:
    raw = raw.rstrip(b"\r\n")
    if not raw.strip():
        raise InvalidLine("linha vazia")

    # O escape=json do nginx não escapa bytes >= 0x80, então UTF-8 inválido chega aqui.
    # Para o parse, troca por U+FFFD; na linha original, guarda o byte como \xNN.
    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as err:
        raise InvalidLine(f"json inválido: {err.msg}") from None
    if not isinstance(data, dict):
        raise InvalidLine("json não é objeto")

    uri = _text(data, "uri")
    decoded = unquote_plus(uri, errors="replace")
    decoded2 = unquote_plus(decoded, errors="replace")

    return Event(
        request_id=_request_id(data),
        ts=_timestamp(data),
        source_ip=_ip(data),
        http_method=_text(data, "method"),
        http_version=_text(data, "protocol"),
        url_original=_clean(uri),
        url_decoded=_clean(decoded),
        url_decoded2=_clean(decoded2),
        url_path=_clean(uri.partition("?")[0]),
        status=_int(data, "status", 100, 599),
        response_bytes=_int(data, "body_bytes_sent", 0, MAX_BIGINT),
        duration_ms=_duration_ms(data),
        user_agent=_text(data, "user_agent"),
        referer=_text(data, "referer"),
        original=_clean(raw.decode("utf-8", errors="backslashreplace")),
    )


def _clean(value: str) -> str:
    # O PostgreSQL recusa \x00 em text, e %00 ou \u0000 vêm do atacante: sem isto, uma
    # única requisição derrubaria o coletor. Surrogates soltos também não viram UTF-8.
    value = value.replace("\x00", "\\x00")
    return value.encode("utf-8", errors="replace").decode("utf-8")


def _field(data: dict[str, Any], key: str) -> Any:
    if key not in data:
        raise InvalidLine(f"campo ausente: {key}")
    return data[key]


def _text(data: dict[str, Any], key: str) -> str:
    value = _field(data, key)
    if not isinstance(value, str):
        raise InvalidLine(f"campo inválido: {key}")
    return _clean(value)


def _int(data: dict[str, Any], key: str, low: int, high: int | None) -> int:
    value = _field(data, key)
    # bool é subclasse de int em Python
    if not isinstance(value, int) or isinstance(value, bool):
        raise InvalidLine(f"campo inválido: {key}")
    if value < low or (high is not None and value > high):
        raise InvalidLine(f"campo fora do intervalo: {key}")
    return value


def _request_id(data: dict[str, Any]) -> str:
    value = _field(data, "request_id")
    if not isinstance(value, str) or not REQUEST_ID.match(value):
        raise InvalidLine("campo inválido: request_id")
    return value


def _ip(data: dict[str, Any]) -> str:
    value = _field(data, "remote_addr")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise InvalidLine("campo inválido: remote_addr") from None


def _timestamp(data: dict[str, Any]) -> datetime:
    # $msec ("1765548202.481") em vez de $time_iso8601, que só tem segundos.
    # Decimal evita o arredondamento de float nos milissegundos.
    value = _field(data, "msec")
    try:
        msec = Decimal(str(value))
    except InvalidOperation:
        raise InvalidLine("campo inválido: msec") from None
    if not msec.is_finite() or msec < 0:
        raise InvalidLine("campo inválido: msec")
    try:
        return datetime(1970, 1, 1, tzinfo=UTC) + timedelta(milliseconds=int(msec * 1000))
    except OverflowError:
        raise InvalidLine("campo fora do intervalo: msec") from None


def _duration_ms(data: dict[str, Any]) -> int:
    value = _field(data, "request_time")
    # json.loads aceita NaN e Infinity, que fariam o round() levantar exceção fora de InvalidLine.
    if (
        not isinstance(value, int | float)
        or isinstance(value, bool)
        or not math.isfinite(value)
        or value < 0
    ):
        raise InvalidLine("campo inválido: request_time")
    ms = round(value * 1000)
    if ms > MAX_DURATION_MS:
        raise InvalidLine("campo fora do intervalo: request_time")
    return ms
