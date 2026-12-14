"""Processo do motor: `python -m siem.engine`. Erro de banco derruba; o compose reinicia."""

from __future__ import annotations

import logging
import os
import signal
import sys
import threading
from pathlib import Path

from siem.engine.rules import load_rules
from siem.engine.runner import Engine
from siem.store.db import connect
from siem.store.engine import PostgresEngineStore

log = logging.getLogger("siem.engine")


def main() -> int:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    ruleset = load_rules(Path(os.environ.get("RULES_DIR", "rules")))
    interval = float(os.environ.get("POLL_INTERVAL", "1"))
    log.info(
        "regras: %s; correlações: %s",
        ", ".join(r.id for r in ruleset.detections),
        ", ".join(c.id for c in ruleset.correlations),
    )

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())

    with connect("siem_engine", "SIEM_ENGINE_PASSWORD") as conn:
        engine = Engine(ruleset, PostgresEngineStore(conn))
        while not stop.is_set():
            if engine.poll() == 0:
                stop.wait(interval)
    return 0


if __name__ == "__main__":
    sys.exit(main())
