from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from siem.engine.correlate import Correlator
from siem.engine.detector import Detector
from siem.engine.model import EngineEvent, Hit
from siem.engine.rules import RuleError, Ruleset, load_rules

T0 = datetime(2026, 1, 1, tzinfo=UTC)


def ev(
    seconds: float, ip: str = "10.0.0.1", status: int = 200, path: str = "/", ua: str = "ua"
) -> EngineEvent:
    ev.n = getattr(ev, "n", 0) + 1  # type: ignore[attr-defined]
    return EngineEvent(
        ev.n,  # type: ignore[attr-defined]
        T0 + timedelta(seconds=seconds),
        ip,
        "GET",
        path,
        path,
        path,
        path,
        status,
        ua,
    )


def ruleset(tmp_path: Path, **files: str) -> Ruleset:
    for name, body in files.items():
        (tmp_path / f"{name}.yml").write_text(body)
    return load_rules(tmp_path)


COUNT = """
id: T1
name: contagem
type: threshold
severity: media
mitre: T1000
match: {status: 404}
window: 10s
threshold: 3
"""

DISTINCT = COUNT.replace("id: T1", "id: T2") + "distinct: url_path\n"

PATTERN = """
id: P1
name: padrão
type: pattern
severity: alta
mitre: T1190
fields: [user_agent]
patterns: ["\\\\bevil\\\\b"]
"""

SEQ = """
id: S1
name: sequência
type: sequence
severity: critica
mitre: [T1000, T1190]
first: [T1]
then: [P1]
within: 5m
"""


def run(rs: Ruleset, events: list[EngineEvent]) -> list[str]:
    d = Detector(rs)
    return [h.rule_id for e in events for h in d.process(e)]


def test_threshold_fires_inside_window_and_resets(tmp_path: Path) -> None:
    rs = ruleset(tmp_path, T1=COUNT)
    assert run(rs, [ev(i, status=404) for i in range(3)]) == ["T1"]
    assert run(rs, [ev(i, status=404) for i in range(6)]) == ["T1", "T1"]


def test_threshold_ignores_events_outside_window(tmp_path: Path) -> None:
    rs = ruleset(tmp_path, T1=COUNT)
    assert run(rs, [ev(i * 6, status=404) for i in range(10)]) == []


def test_threshold_is_per_ip(tmp_path: Path) -> None:
    rs = ruleset(tmp_path, T1=COUNT)
    events = [ev(i, ip=f"10.0.0.{i % 3}", status=404) for i in range(6)]
    assert run(rs, events) == []


def test_match_filters_events(tmp_path: Path) -> None:
    rs = ruleset(tmp_path, T1=COUNT)
    assert run(rs, [ev(i, status=200) for i in range(10)]) == []


def test_distinct_counts_unique_values(tmp_path: Path) -> None:
    rs = ruleset(tmp_path, T2=DISTINCT)
    assert run(rs, [ev(i, status=404, path="/same") for i in range(10)]) == []
    assert run(rs, [ev(i, status=404, path=f"/p{i}") for i in range(3)]) == ["T2"]


def test_pattern(tmp_path: Path) -> None:
    rs = ruleset(tmp_path, P1=PATTERN)
    assert run(rs, [ev(0, ua="EVIL scanner"), ev(1, ua="medieval")]) == ["P1"]


def test_sequence_requires_order_and_window(tmp_path: Path) -> None:
    rs = ruleset(tmp_path, T1=COUNT, P1=PATTERN, S1=SEQ)
    c = Correlator(rs.correlations)
    ip = "10.0.0.9"
    assert c.process(Hit("P1", ip, T0, 1)) == []  # ataque antes do reconhecimento
    assert c.process(Hit("T1", ip, T0 + timedelta(minutes=1), 2)) == []
    inc = c.process(Hit("P1", ip, T0 + timedelta(minutes=2), 3))
    assert [i.correlation_id for i in inc] == ["S1"]
    assert c.process(Hit("P1", "10.0.0.8", T0 + timedelta(minutes=2), 4)) == []
    assert c.process(Hit("P1", ip, T0 + timedelta(minutes=10), 5)) == []


def test_correlator_forgets_recon_outside_window(tmp_path: Path) -> None:
    rs = ruleset(tmp_path, T1=COUNT, P1=PATTERN, S1=SEQ)
    c = Correlator(rs.correlations)
    c.process(Hit("T1", "10.0.0.9", T0, 1))
    c.prune(T0 + timedelta(minutes=4))
    assert c.last_first
    c.prune(T0 + timedelta(minutes=6))
    assert c.last_first == {}


def test_prune_drops_idle_windows(tmp_path: Path) -> None:
    d = Detector(ruleset(tmp_path, T1=COUNT))
    d.process(ev(0, status=404))
    d.prune(T0 + timedelta(minutes=1))
    assert d.windows == {}


@pytest.mark.parametrize(
    ("body", "error"),
    [
        (COUNT.replace("severity: media", "severity: grave"), "severity"),
        (COUNT.replace("mitre: T1000", "mitre: X1"), "mitre"),
        (COUNT.replace("window: 10s", "window: dez"), "duração"),
        (COUNT.replace("{status: 404}", "{statuz: 404}"), "campo desconhecido"),
        (COUNT.replace("threshold: 3", "threshold: 0"), "threshold"),
        (COUNT.replace("type: threshold", "type: magia"), "type"),
        (PATTERN.replace("\\\\bevil\\\\b", "(abre"), "regex"),
    ],
)
def test_invalid_rules_are_rejected(tmp_path: Path, body: str, error: str) -> None:
    name = "P1" if "pattern" in body else "T1"
    with pytest.raises(RuleError, match=error):
        ruleset(tmp_path, **{name: body})


def test_file_name_must_match_id(tmp_path: Path) -> None:
    with pytest.raises(RuleError, match="diferente do nome"):
        ruleset(tmp_path, OUTRO=COUNT)


def test_sequence_must_reference_existing_rules(tmp_path: Path) -> None:
    with pytest.raises(RuleError, match="inexistentes"):
        ruleset(tmp_path, P1=PATTERN, S1=SEQ)


def test_project_rules_load() -> None:
    rs = load_rules(Path(__file__).resolve().parents[2] / "rules")
    assert {r.id for r in rs.detections} == {"R03", "R04", "R05", "R06", "R07"}
    assert [c.id for c in rs.correlations] == ["C02"]
