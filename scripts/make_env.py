"""Imprime um .env a partir do .env.example, com senha aleatória em todo *_PASSWORD."""

from __future__ import annotations

import secrets
import sys
from pathlib import Path

DEFAULTS = {"POSTGRES_USER": "siem_admin", "BAIT_USER": "admin"}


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


def main() -> int:
    template = Path(sys.argv[1] if len(sys.argv) > 1 else ".env.example")
    for line in template.read_text(encoding="utf-8").splitlines():
        print(fill(line))
    return 0


if __name__ == "__main__":
    sys.exit(main())
