"""Login do usuário único do painel e sessões em memória."""

from __future__ import annotations

import hmac
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Literal

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

SESSION_TTL = 8 * 3600
MAX_FAILURES = 10
LOCKOUT = 300


@dataclass
class Auth:
    user: str
    password_hash: str
    sessions: dict[str, tuple[str, float]] = field(default_factory=dict)
    failures: list[float] = field(default_factory=list)
    hasher: PasswordHasher = field(default_factory=PasswordHasher)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @classmethod
    def from_password(cls, user: str, password: str) -> Auth:
        # O .env guarda a senha em claro, como as do banco; o processo só mantém o hash.
        return cls(user, PasswordHasher().hash(password))

    def locked(self, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        self.failures = [t for t in self.failures if now - t < LOCKOUT]
        return len(self.failures) >= MAX_FAILURES

    def attempt(self, user: str, password: str) -> Literal["ok", "falha", "bloqueado"]:
        # O FastAPI roda as rotas síncronas em threads: sem a trava, várias tentativas
        # simultâneas passariam por locked() antes de qualquer uma registrar a falha.
        with self._lock:
            if self.locked():
                return "bloqueado"
            return "ok" if self.verify(user, password) else "falha"

    def verify(self, user: str, password: str) -> bool:
        # Argon2 roda sempre, mesmo com usuário errado: o tempo de resposta não revela
        # qual dos dois campos falhou.
        password_ok: bool
        try:
            password_ok = self.hasher.verify(self.password_hash, password)
        except VerifyMismatchError:
            password_ok = False
        ok = hmac.compare_digest(user.encode(), self.user.encode()) and password_ok
        if not ok:
            self.failures.append(time.monotonic())
        return ok

    def open_session(self) -> str:
        token = secrets.token_urlsafe(32)
        self.sessions[token] = (self.user, time.monotonic() + SESSION_TTL)
        return token

    def session_user(self, token: str | None) -> str | None:
        if not token or token not in self.sessions:
            return None
        user, expires = self.sessions[token]
        if time.monotonic() > expires:
            del self.sessions[token]
            return None
        return user

    def close_session(self, token: str | None) -> None:
        if token:
            self.sessions.pop(token, None)
