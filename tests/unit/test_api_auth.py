import time

import pytest
from siem_api import auth as auth_module
from siem_api.auth import Auth


@pytest.fixture
def auth() -> Auth:
    return Auth.from_password("analista", "s3nha-forte")


def test_password_is_kept_only_as_argon2_hash(auth: Auth) -> None:
    assert auth.password_hash.startswith("$argon2id$")
    assert "s3nha-forte" not in auth.password_hash


def test_verify(auth: Auth) -> None:
    assert auth.verify("analista", "s3nha-forte")
    assert not auth.verify("analista", "errada")
    assert not auth.verify("root", "s3nha-forte")


def test_lockout_after_many_failures(auth: Auth) -> None:
    for _ in range(auth_module.MAX_FAILURES):
        auth.verify("analista", "errada")
    assert auth.locked()


def test_sessions(auth: Auth) -> None:
    token = auth.open_session()
    assert auth.session_user(token) == "analista"
    assert auth.session_user("forjado") is None
    assert auth.session_user(None) is None
    auth.close_session(token)
    assert auth.session_user(token) is None


def test_session_expires(auth: Auth, monkeypatch: pytest.MonkeyPatch) -> None:
    token = auth.open_session()
    later = time.monotonic() + auth_module.SESSION_TTL + 1
    monkeypatch.setattr(time, "monotonic", lambda: later)
    assert auth.session_user(token) is None
