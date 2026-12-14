from collections.abc import Sequence
from pathlib import Path

import pytest

from siem.collector import Collector, split_lines
from siem.normalize import Event
from siem.store.ingest import Checkpoint, Rejected
from tests.support.nginx import nginx_line


class FakeStore:
    """Banco em memória com a mesma garantia do real: o lote entra inteiro ou não entra."""

    def __init__(self) -> None:
        self.events: dict[str, Event] = {}
        self.rejected: list[Rejected] = []
        self.checkpoints: dict[str, Checkpoint] = {}
        self.fail_next = False

    def load_checkpoint(self, name: str) -> Checkpoint | None:
        return self.checkpoints.get(name)

    def commit_batch(
        self,
        name: str,
        source: str,
        events: Sequence[Event],
        rejected: Sequence[Rejected],
        checkpoint: Checkpoint,
    ) -> None:
        if self.fail_next:
            self.fail_next = False
            raise ConnectionError("banco caiu")
        for e in events:
            self.events.setdefault(e.request_id, e)
        self.rejected.extend(rejected)
        self.checkpoints[name] = checkpoint


@pytest.fixture
def log(tmp_path: Path) -> Path:
    return tmp_path / "access.json"


def append(path: Path, data: bytes) -> None:
    with path.open("ab") as f:
        f.write(data)


def drain(collector: Collector) -> None:
    while collector.poll():
        pass


def test_split_lines_keeps_incomplete_tail() -> None:
    lines, consumed = split_lines(b"a\nbc\nde", base=100)
    assert lines == [(100, b"a\n"), (102, b"bc\n")]
    assert consumed == 5


def test_reads_everything_and_stops(log: Path) -> None:
    store = FakeStore()
    append(log, b"".join(nginx_line() for _ in range(5)))
    collector = Collector(log, store)
    drain(collector)
    assert len(store.events) == 5
    assert store.checkpoints[collector.name].position == log.stat().st_size
    assert collector.poll() == 0


def test_missing_file_is_not_an_error(log: Path) -> None:
    assert Collector(log, FakeStore()).poll() == 0


def test_incomplete_line_waits_for_the_rest(log: Path) -> None:
    store = FakeStore()
    line = nginx_line()
    append(log, line[:20])
    collector = Collector(log, store)
    assert collector.poll() == 0
    append(log, line[20:])
    assert collector.poll() == 1
    assert len(store.events) == 1


def test_invalid_line_is_rejected_with_offset(log: Path) -> None:
    store = FakeStore()
    good = nginx_line()
    append(log, good + b"isto nao e json\n")
    drain(Collector(log, store))
    assert len(store.events) == 1
    assert store.rejected[0].offset == len(good)
    assert store.rejected[0].reason.startswith("json inválido")


def test_restart_resumes_without_loss_or_duplicates(log: Path) -> None:
    store = FakeStore()
    lines = [nginx_line() for _ in range(10)]
    append(log, b"".join(lines[:4]))
    drain(Collector(log, store, max_read=700))

    append(log, b"".join(lines[4:]))
    drain(Collector(log, store, max_read=700))  # "reinício": instância nova, mesmo banco

    assert len(store.events) == 10


def test_failed_commit_rereads_the_same_batch(log: Path) -> None:
    store = FakeStore()
    append(log, b"".join(nginx_line() for _ in range(3)))
    collector = Collector(log, store)
    store.fail_next = True
    with pytest.raises(ConnectionError):
        collector.poll()
    assert collector.position == 0
    drain(Collector(log, store))
    assert len(store.events) == 3


def test_truncated_file_starts_over(log: Path) -> None:
    store = FakeStore()
    append(log, b"".join(nginx_line() for _ in range(5)))
    drain(Collector(log, store))
    log.write_bytes(nginx_line())
    collector = Collector(log, store)
    drain(collector)
    assert len(store.events) == 6
    assert collector.position == log.stat().st_size


def test_replaced_file_starts_over_even_if_larger(log: Path) -> None:
    store = FakeStore()
    append(log, b"".join(nginx_line() for _ in range(2)))
    drain(Collector(log, store))
    # Rotação com o coletor parado: o arquivo novo já passou da posição salva.
    rotated = log.with_suffix(".1")
    log.rename(rotated)
    append(log, b"".join(nginx_line() for _ in range(5)))
    rotated.unlink()
    drain(Collector(log, store))
    assert len(store.events) == 7


def test_line_longer_than_a_batch_does_not_block(log: Path) -> None:
    store = FakeStore()
    append(log, b"x" * 1000 + b"\n" + nginx_line())
    drain(Collector(log, store, max_read=500))
    assert store.rejected[0].reason == "linha longa demais"
    assert len(store.events) == 1
