"""Lê o log do nginx a partir do último checkpoint e entrega lotes ao banco."""

from __future__ import annotations

import logging
from pathlib import Path

from siem.normalize import Event, InvalidLine, parse_line
from siem.store.ingest import Checkpoint, IngestStore, Rejected

log = logging.getLogger(__name__)

MAX_READ = 1 << 20  # 1 MiB por lote


def split_lines(chunk: bytes, base: int) -> tuple[list[tuple[int, bytes]], int]:
    """Linhas completas de `chunk` com o offset de cada uma, e quantos bytes elas ocupam.

    O que vem depois do último \\n fica de fora: o nginx pode estar no meio da escrita.
    """
    lines: list[tuple[int, bytes]] = []
    start = 0
    while (end := chunk.find(b"\n", start)) >= 0:
        lines.append((base + start, chunk[start : end + 1]))
        start = end + 1
    return lines, start


class Collector:
    def __init__(self, path: Path, store: IngestStore, max_read: int = MAX_READ) -> None:
        self.path = path
        self.store = store
        self.max_read = max_read
        self.name = f"collector:{path}"
        checkpoint = store.load_checkpoint(self.name)
        self.position = checkpoint.position if checkpoint else 0
        self.inode = checkpoint.inode if checkpoint else None

    def poll(self) -> int:
        """Processa um lote do que houver de novo. Devolve quantas linhas consumiu."""
        try:
            st = self.path.stat()
        except FileNotFoundError:
            return 0
        size = st.st_size

        # Recomeçar do zero não duplica: o banco ignora request_id repetido.
        if self.inode is not None and st.st_ino != self.inode:
            log.warning(
                "%s foi trocado (inode %d -> %d): recomeçando do início",
                self.path,
                self.inode,
                st.st_ino,
            )
            self.position = 0
        self.inode = st.st_ino
        if size < self.position:
            log.warning(
                "%s encolheu (%d < %d): recomeçando do início", self.path, size, self.position
            )
            self.position = 0
        if size == self.position:
            return 0

        with self.path.open("rb") as f:
            f.seek(self.position)
            chunk = f.read(min(size - self.position, self.max_read))

        lines, consumed = split_lines(chunk, self.position)
        events: list[Event] = []
        rejected: list[Rejected] = []

        if not lines:
            if len(chunk) < self.max_read:
                return 0  # linha incompleta: espera o resto
            # Linha maior que um lote inteiro: sem isto o coletor ficaria preso nela.
            rejected.append(Rejected(self.position, chunk, "linha longa demais"))
            consumed = len(chunk)

        for offset, raw in lines:
            try:
                events.append(parse_line(raw))
            except InvalidLine as err:
                rejected.append(Rejected(offset, raw, str(err)))

        new_position = self.position + consumed
        self.store.commit_batch(
            self.name, str(self.path), events, rejected, Checkpoint(new_position, st.st_ino)
        )
        # Só avança na memória depois do commit: se ele falhar, o lote é relido.
        self.position = new_position

        if rejected:
            log.warning("%d linha(s) rejeitada(s) neste lote", len(rejected))
        return len(lines) or len(rejected)
