"""Processo do coletor: `python -m siem.collector`.

Erros de banco derrubam o processo de propósito. O compose reinicia o contêiner e o
coletor retoma do checkpoint, que só avança junto com os eventos.
"""

from __future__ import annotations

import logging
import os
import signal
import sys
import threading
from pathlib import Path

from siem.collector.tail import Collector
from siem.store.db import connect
from siem.store.ingest import PostgresIngestStore

log = logging.getLogger("siem.collector")


def main() -> int:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    path = Path(os.environ.get("LOG_PATH", "/var/log/nginx/siem/access.json"))
    interval = float(os.environ.get("POLL_INTERVAL", "0.5"))

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())

    with connect("siem_ingest", "SIEM_INGEST_PASSWORD") as conn:
        collector = Collector(path, PostgresIngestStore(conn))
        log.info("lendo %s a partir do byte %d", path, collector.position)
        while not stop.is_set():
            if collector.poll() == 0:
                stop.wait(interval)
    log.info("encerrado no byte %d", collector.position)
    return 0


if __name__ == "__main__":
    sys.exit(main())
