"""Gera o .env a partir do .env.example, com senha aleatória em todo *_PASSWORD.

make_env.py .env.example                   imprime um .env completo
make_env.py .env.example --missing .env    imprime só as chaves que faltam
"""

from __future__ import annotations

import secrets
import sys
from pathlib import Path

DEFAULTS = {"POSTGRES_USER": "siem_admin", "BAIT_USER": "admin", "DASHBOARD_USER": "analista"}


def fill(line: str) -> str:
    key, sep, value = line.partition("=")
    if not sep or line.lstrip().startswith("#"):
        return line
    key = key.strip()
    if key.endswith("_PASSWORD"):
        return f"{key}={secrets.token_urlsafe(24)}"
    if not value and key in DEFAULTS:
        return f"{key}={DEFAULTS[key]}"
    return line


def keys(path: Path) -> set[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return {line.partition("=")[0].strip() for line in lines if "=" in line}


def is_setting(line: str) -> bool:
    return "=" in line and not line.lstrip().startswith("#")


def main() -> int:
    args = sys.argv[1:]
    template = Path(args[0] if args else ".env.example")
    existing = keys(Path(args[2])) if len(args) == 3 and args[1] == "--missing" else None
    for line in template.read_text(encoding="utf-8").splitlines():
        if existing is not None and not (
            is_setting(line) and line.split("=")[0].strip() not in existing
        ):
            continue  # modo --missing: só imprime chaves ausentes
        print(fill(line))
    return 0


if __name__ == "__main__":
    sys.exit(main())
