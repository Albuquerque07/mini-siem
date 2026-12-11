"""Aplicação-isca: superfície mínima e realista para gerar tráfego observável.

Só stdlib, de propósito: menos dependências, menos superfície. O roteamento é uma
função pura (`route`) para poder ser testado sem subir servidor.
"""

from __future__ import annotations

import hmac
import html
import os
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

MAX_BODY = 4096

PRODUCTS = {
    1: "Teclado mecânico",
    2: "Mouse sem fio",
    3: "Monitor 27 polegadas",
    4: "Headset",
    5: "Webcam HD",
}


@dataclass
class Response:
    status: int
    body: str
    headers: dict[str, str] = field(default_factory=dict)


def _page(title: str, content: str) -> str:
    return (
        "<!doctype html><html lang='pt-BR'><head><meta charset='utf-8'>"
        f"<title>{html.escape(title)} · Loja Isca</title></head><body>"
        "<nav><a href='/'>Início</a> · <a href='/products'>Produtos</a> · "
        "<a href='/search'>Busca</a> · <a href='/login'>Entrar</a></nav>"
        f"<main>{content}</main></body></html>"
    )


LOGIN_FORM = (
    "<form method='post' action='/login'>"
    "<input name='username' placeholder='usuário'>"
    "<input name='password' type='password' placeholder='senha'>"
    "<button>Entrar</button></form>"
)


def _check_credentials(form: dict[str, list[str]], user: str, password: str) -> bool:
    given_user = form.get("username", [""])[0]
    given_pass = form.get("password", [""])[0]
    # compare_digest nos dois campos, sem curto-circuito: tempo constante.
    ok_user = hmac.compare_digest(given_user.encode(), user.encode())
    ok_pass = hmac.compare_digest(given_pass.encode(), password.encode())
    return ok_user & ok_pass


def route(method: str, target: str, body: bytes, user: str, password: str) -> Response:
    parts = urlsplit(target)
    path = parts.path
    query = parse_qs(parts.query)

    if method == "GET":
        if path == "/":
            return Response(200, _page("Início", "<h1>Bem-vindo à Loja Isca</h1>"))
        if path == "/about":
            return Response(200, _page("Sobre", "<h1>Sobre nós</h1>"))
        if path == "/products":
            items = "".join(
                f"<li><a href='/products/{pid}'>{html.escape(name)}</a></li>"
                for pid, name in PRODUCTS.items()
            )
            return Response(200, _page("Produtos", f"<ul>{items}</ul>"))
        if path.startswith("/products/"):
            pid = path.removeprefix("/products/")
            if pid.isdigit() and int(pid) in PRODUCTS:
                return Response(
                    200, _page("Produto", f"<h1>{html.escape(PRODUCTS[int(pid)])}</h1>")
                )
        if path == "/search":
            term = query.get("q", [""])[0]
            hits = [n for n in PRODUCTS.values() if term and term.lower() in n.lower()]
            listing = "".join(f"<li>{html.escape(n)}</li>" for n in hits)
            return Response(
                200,
                _page("Busca", f"<p>Resultados para: {html.escape(term)}</p><ul>{listing}</ul>"),
            )
        if path == "/login":
            return Response(200, _page("Entrar", LOGIN_FORM))
        if path == "/account":
            return Response(200, _page("Conta", "<h1>Sua conta</h1>"))
        return Response(404, _page("Não encontrado", "<h1>404</h1>"))

    if method == "POST" and path == "/login":
        form = parse_qs(body.decode("utf-8", errors="replace"))
        if _check_credentials(form, user, password):
            return Response(302, "", {"Location": "/account"})
        return Response(401, _page("Entrar", "<p>Credenciais inválidas</p>" + LOGIN_FORM))

    return Response(405, _page("Método não permitido", "<h1>405</h1>"), {"Allow": "GET, POST"})


class Handler(BaseHTTPRequestHandler):
    server_version = "LojaIsca"
    sys_version = ""
    user = ""
    password = ""

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            self.send_error(413)
            return
        body = self.rfile.read(length) if length > 0 else b""
        resp = route(self.command, self.path, body, self.user, self.password)
        payload = resp.body.encode()
        self.send_response(resp.status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        for key, value in resp.headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_DELETE = _handle

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        pass  # quem registra é o nginx


def main() -> None:
    Handler.user = os.environ.get("BAIT_USER", "admin")
    Handler.password = os.environ["BAIT_PASSWORD"]
    server = ThreadingHTTPServer(("0.0.0.0", 8000), Handler)  # noqa: S104  (só na rede do lab)
    server.serve_forever()


if __name__ == "__main__":
    main()
