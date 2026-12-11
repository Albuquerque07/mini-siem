"""Simulador de tráfego legítimo para a aplicação-isca.

Três perfis (browse, search, login). A sequência de requisições é determinística:
o gerador é semeado com SEED e o nome do perfil, então a mesma semente produz o
mesmo tráfego, o que torna a medição de falsos positivos reprodutível.
"""

from __future__ import annotations

import os
import random
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
]

BROWSE_PATHS = [
    "/",
    "/about",
    "/products",
    "/products/1",
    "/products/2",
    "/products/3",
    "/products/4",
    "/products/5",
    "/login",
]
SEARCH_TERMS = [
    "teclado",
    "mouse",
    "monitor",
    "headset",
    "webcam",
    "cabo usb",
    "monitor 27",
    "fone sem fio",
    "promoção",
    "café & cia",
]

PROFILES = ("browse", "search", "login")
LOGIN_FAILURE_RATE = 0.1  # erro de digitação ocasional, bem abaixo do limiar da R03


@dataclass(frozen=True)
class Request:
    method: str
    path: str
    body: bytes | None = None


def next_request(rng: random.Random, profile: str, user: str, password: str) -> Request:
    if profile == "browse":
        # De vez em quando o navegador pede o favicon, que não existe: 404 legítimo.
        if rng.random() < 0.05:
            return Request("GET", "/favicon.ico")
        return Request("GET", rng.choice(BROWSE_PATHS))
    if profile == "search":
        term = rng.choice(SEARCH_TERMS)
        return Request("GET", "/search?" + urllib.parse.urlencode({"q": term}))
    if profile == "login":
        wrong = rng.random() < LOGIN_FAILURE_RATE
        given = password + "x" if wrong else password
        body = urllib.parse.urlencode({"username": user, "password": given}).encode()
        return Request("POST", "/login", body)
    raise ValueError(f"perfil desconhecido: {profile}")


def send(target: str, req: Request, user_agent: str) -> int:
    http_req = urllib.request.Request(  # noqa: S310  (alvo fixo do lab, via env)
        target + req.path,
        data=req.body,
        method=req.method,
        headers={"User-Agent": user_agent},
    )
    try:
        with urllib.request.urlopen(http_req, timeout=5) as resp:  # noqa: S310  (URL do lab)
            return int(resp.status)
    except urllib.error.HTTPError as err:
        return err.code


def main() -> int:
    profile = os.environ["PROFILE"]
    if profile not in PROFILES:
        print(f"PROFILE deve ser um de {PROFILES}", file=sys.stderr)
        return 2
    target = os.environ.get("TARGET", "http://nginx")
    seed = os.environ.get("SEED", "42")
    max_requests = int(os.environ.get("MAX_REQUESTS", "0"))  # 0 = sem fim
    min_delay = float(os.environ.get("MIN_DELAY", "0.5"))
    max_delay = float(os.environ.get("MAX_DELAY", "3.0"))
    user = os.environ.get("BAIT_USER", "admin")
    password = os.environ["BAIT_PASSWORD"]

    rng = random.Random(f"{seed}:{profile}")
    user_agent = rng.choice(USER_AGENTS)  # um "usuário" por perfil, UA estável
    sent = 0
    while max_requests == 0 or sent < max_requests:
        req = next_request(rng, profile, user, password)
        try:
            status = send(target, req, user_agent)
            print(f"{profile} {req.method} {req.path} -> {status}", flush=True)
        except (urllib.error.URLError, OSError) as err:
            print(f"{profile}: alvo indisponível ({err}), tentando de novo", flush=True)
        sent += 1
        time.sleep(rng.uniform(min_delay, max_delay))
    return 0


if __name__ == "__main__":
    sys.exit(main())
