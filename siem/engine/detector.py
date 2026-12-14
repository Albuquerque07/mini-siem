"""Avalia eventos contra as regras de limiar e de padrão."""

from __future__ import annotations

from collections import Counter, deque
from datetime import datetime

from siem.engine.model import EngineEvent, Hit
from siem.engine.rules import Match, PatternRule, Ruleset, ThresholdRule


def matches(match: Match, ev: EngineEvent) -> bool:
    return all(getattr(ev, field) in allowed for field, allowed in match.items())


class Window:
    """Janela deslizante por tempo do evento, não do relógio: reprocessar dá o mesmo resultado."""

    def __init__(self, rule: ThresholdRule) -> None:
        self.rule = rule
        self.entries: deque[tuple[datetime, str]] = deque()
        self.distinct: Counter[str] = Counter()

    def add(self, ev: EngineEvent) -> bool:
        value = str(getattr(ev, self.rule.distinct)) if self.rule.distinct else ""
        self.entries.append((ev.ts, value))
        self.distinct[value] += 1

        limit = ev.ts - self.rule.window
        while self.entries and self.entries[0][0] <= limit:
            _, old = self.entries.popleft()
            self.distinct[old] -= 1
            if not self.distinct[old]:
                del self.distinct[old]

        count = len(self.distinct) if self.rule.distinct else len(self.entries)
        if count < self.rule.threshold:
            return False
        # Zera ao disparar: cada disparo representa N novos eventos, e hit_count no
        # alerta vira "quantas vezes o limiar foi atingido".
        self.entries.clear()
        self.distinct.clear()
        return True


class Detector:
    def __init__(self, ruleset: Ruleset) -> None:
        self.ruleset = ruleset
        self.windows: dict[tuple[str, str], Window] = {}

    def process(self, ev: EngineEvent) -> list[Hit]:
        hits: list[Hit] = []
        for rule in self.ruleset.detections:
            if not matches(rule.match, ev):
                continue
            if isinstance(rule, ThresholdRule):
                fired = self._window(rule, ev.source_ip).add(ev)
            else:
                fired = _pattern_fires(rule, ev)
            if fired:
                hits.append(Hit(rule.id, ev.source_ip, ev.ts, ev.id))
        return hits

    def _window(self, rule: ThresholdRule, ip: str) -> Window:
        key = (rule.id, ip)
        if key not in self.windows:
            self.windows[key] = Window(rule)
        return self.windows[key]

    def prune(self, now: datetime) -> None:
        """Descarta janelas paradas há mais que a própria duração (IPs que sumiram)."""
        stale = [
            key
            for key, w in self.windows.items()
            if not w.entries or w.entries[-1][0] <= now - w.rule.window
        ]
        for key in stale:
            del self.windows[key]


def _pattern_fires(rule: PatternRule, ev: EngineEvent) -> bool:
    values = [str(getattr(ev, field)) for field in rule.fields]
    return any(p.search(v) for p in rule.patterns for v in values)
