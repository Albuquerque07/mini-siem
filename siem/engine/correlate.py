"""Correlação por sequência: regra de `first` seguida de regra de `then`, mesmo IP."""

from __future__ import annotations

from datetime import datetime

from siem.engine.model import Hit, IncidentHit
from siem.engine.rules import SequenceRule


class Correlator:
    def __init__(self, rules: tuple[SequenceRule, ...]) -> None:
        self.rules = rules
        self.last_first: dict[tuple[str, str], datetime] = {}

    def remember(self, rule_id: str, ip: str, ts: datetime) -> None:
        for rule in self.rules:
            if rule_id in rule.first:
                key = (rule.id, ip)
                if key not in self.last_first or self.last_first[key] < ts:
                    self.last_first[key] = ts

    def process(self, hit: Hit) -> list[IncidentHit]:
        incidents: list[IncidentHit] = []
        for rule in self.rules:
            if hit.rule_id in rule.then:
                seen = self.last_first.get((rule.id, hit.source_ip))
                # Só conta reconhecimento ANTES do ataque e dentro da janela.
                if seen is not None and seen <= hit.ts <= seen + rule.within:
                    incidents.append(IncidentHit(rule.id, hit.source_ip, hit.ts, hit.event_id))
        self.remember(hit.rule_id, hit.source_ip, hit.ts)
        return incidents

    def prune(self, now: datetime) -> None:
        """Esquece reconhecimentos que já não abrem incidente (fora da janela `within`)."""
        within = {rule.id: rule.within for rule in self.rules}
        stale = [key for key, ts in self.last_first.items() if ts + within[key[0]] < now]
        for key in stale:
            del self.last_first[key]
