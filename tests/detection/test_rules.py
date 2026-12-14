"""Cada regra tem fixtures positiva e negativa, e o motor se comporta como elas dizem.

fixtures/<ID>/positive.jsonl  precisa disparar <ID>
fixtures/<ID>/negative.jsonl  não pode disparar <ID>

As linhas estão no formato do log do nginx e passam pelo normalizador, como em produção.
"""

from pathlib import Path

import pytest

from siem.engine.correlate import Correlator
from siem.engine.detector import Detector
from siem.engine.model import EngineEvent
from siem.engine.rules import Ruleset, load_rules
from siem.normalize import parse_line

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).parent / "fixtures"
RULES = load_rules(ROOT / "rules")
IDS = [r.id for r in RULES.detections] + [c.id for c in RULES.correlations]


def fired(ruleset: Ruleset, path: Path) -> set[str]:
    detector = Detector(ruleset)
    correlator = Correlator(ruleset.correlations)
    result: set[str] = set()
    for i, raw in enumerate(path.read_bytes().splitlines(keepends=True), start=1):
        e = parse_line(raw)
        ev = EngineEvent(
            i,
            e.ts,
            e.source_ip,
            e.http_method,
            e.url_path,
            e.url_original,
            e.url_decoded,
            e.url_decoded2,
            e.status,
            e.user_agent,
        )
        for hit in detector.process(ev):
            result.add(hit.rule_id)
            result.update(inc.correlation_id for inc in correlator.process(hit))
    return result


@pytest.mark.parametrize("rule_id", IDS)
def test_positive_fixture_fires(rule_id: str) -> None:
    path = FIXTURES / rule_id / "positive.jsonl"
    assert path.exists(), f"falta {path.relative_to(ROOT)}"
    assert rule_id in fired(RULES, path)


@pytest.mark.parametrize("rule_id", IDS)
def test_negative_fixture_does_not_fire(rule_id: str) -> None:
    path = FIXTURES / rule_id / "negative.jsonl"
    assert path.exists(), f"falta {path.relative_to(ROOT)}"
    assert rule_id not in fired(RULES, path)
