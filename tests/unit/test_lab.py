"""Testes do laboratório: a isca responde como as regras esperam e o simulador é reprodutível."""

import random

import bait
import simulator

USER, PASSWORD = "admin", "s3nha"


def login(user: str, password: str) -> bait.Response:
    body = f"username={user}&password={password}".encode()
    return bait.route("POST", "/login", body, USER, PASSWORD)


def test_login_ok_redirects() -> None:
    resp = login(USER, PASSWORD)
    assert resp.status == 302
    assert resp.headers["Location"] == "/account"


def test_login_failure_is_401() -> None:
    assert login(USER, "errada").status == 401
    assert login("root", PASSWORD).status == 401


def test_unknown_path_is_404() -> None:
    assert bait.route("GET", "/wp-admin", b"", USER, PASSWORD).status == 404
    assert bait.route("GET", "/products/999", b"", USER, PASSWORD).status == 404


def test_search_escapes_reflected_term() -> None:
    resp = bait.route("GET", "/search?q=%3Cscript%3E", b"", USER, PASSWORD)
    assert resp.status == 200
    assert "<script>" not in resp.body
    assert "&lt;script&gt;" in resp.body


def sequence(seed: str, profile: str, n: int = 50) -> list[simulator.Request]:
    rng = random.Random(f"{seed}:{profile}")
    return [simulator.next_request(rng, profile, USER, PASSWORD) for _ in range(n)]


def test_simulator_is_deterministic() -> None:
    for profile in simulator.PROFILES:
        assert sequence("42", profile) == sequence("42", profile)
    assert sequence("42", "browse") != sequence("43", "browse")


def test_simulator_login_failures_are_occasional() -> None:
    reqs = sequence("42", "login", n=500)
    failures = sum(1 for r in reqs if r.body and b"password=s3nhax" in r.body)
    assert 0 < failures < 100  # existe erro, mas raro
