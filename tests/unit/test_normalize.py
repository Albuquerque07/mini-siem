import json
from datetime import UTC, datetime
from typing import Any

import pytest

from siem.normalize import InvalidLine, parse_line

BASE: dict[str, Any] = {
    "time": "2025-12-12T14:03:22+00:00",
    "msec": "1765548202.481",
    "remote_addr": "10.77.0.66",
    "method": "GET",
    "uri": "/search?q=teclado",
    "protocol": "HTTP/1.1",
    "status": 200,
    "body_bytes_sent": 512,
    "request_time": 0.004,
    "referer": "",
    "user_agent": "Mozilla/5.0",
    "request_id": "0123456789abcdef0123456789abcdef",
}


def line(**overrides: Any) -> bytes:
    return (json.dumps({**BASE, **overrides}) + "\n").encode()


def test_valid_line() -> None:
    ev = parse_line(line())
    assert ev.ts == datetime(2025, 12, 12, 14, 3, 22, 481000, tzinfo=UTC)
    assert ev.source_ip == "10.77.0.66"
    assert ev.url_path == "/search"
    assert ev.status == 200
    assert ev.duration_ms == 4
    assert ev.original == line().decode().rstrip("\n")


def test_to_ecs() -> None:
    ecs = parse_line(line()).to_ecs()
    assert ecs["@timestamp"] == "2025-12-12T14:03:22.481000Z"
    assert ecs["source"]["ip"] == "10.77.0.66"
    assert ecs["http"]["response"]["status_code"] == 200
    assert ecs["url"]["original"] == "/search?q=teclado"


def test_url_decoded_once_and_twice() -> None:
    ev = parse_line(line(uri="/products?id=1%2527+OR+1=1"))
    assert ev.url_decoded == "/products?id=1%27 OR 1=1"
    assert ev.url_decoded2 == "/products?id=1' OR 1=1"


def test_null_bytes_never_reach_the_database() -> None:
    ev = parse_line(line(uri="/etc/passwd%00.png", user_agent="a\u0000b"))
    for value in (ev.url_decoded, ev.url_decoded2, ev.user_agent, ev.original):
        assert "\x00" not in value
    assert ev.url_decoded == "/etc/passwd\\x00.png"


def test_invalid_utf8_still_becomes_event() -> None:
    raw = line(user_agent="XX").replace(b"XX", b"\xff\xfe")
    ev = parse_line(raw)
    assert ev.user_agent == "��"
    assert "\\xff\\xfe" in ev.original


def test_script_payload_is_kept_as_text() -> None:
    ev = parse_line(line(user_agent="<script>alert(1)</script>"))
    assert ev.user_agent == "<script>alert(1)</script>"


def test_bad_request_with_empty_method_is_an_event() -> None:
    ev = parse_line(line(method="", uri="", protocol="", status=400))
    assert ev.status == 400
    assert ev.url_path == ""


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        (b"", "linha vazia"),
        (b'{"msec": "1"', "json inválido"),
        (b"[1, 2]", "não é objeto"),
        (line(remote_addr="999.1.1.1"), "remote_addr"),
        (line(request_id="../../etc"), "request_id"),
        (line(status="200"), "status"),
        (line(status=True), "status"),
        (line(status=0), "status"),
        (line(msec="ontem"), "msec"),
        (line(msec="1e30"), "msec"),
        (line(request_time=-1), "request_time"),
        (line(request_time=float("nan")), "request_time"),
        (line(request_time=float("inf")), "request_time"),
        (line(request_time=1e12), "request_time"),
        (line(body_bytes_sent=2**63), "body_bytes_sent"),
        (line(user_agent=None), "user_agent"),
    ],
)
def test_invalid_lines(raw: bytes, reason: str) -> None:
    with pytest.raises(InvalidLine, match=reason):
        parse_line(raw)


def test_missing_field() -> None:
    data = dict(BASE)
    del data["status"]
    with pytest.raises(InvalidLine, match="campo ausente: status"):
        parse_line(json.dumps(data).encode())
