"""Laço do motor: lê eventos novos, avalia, grava alertas e incidentes."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Protocol

from siem.engine.correlate import Correlator
from siem.engine.detector import Detector
from siem.engine.model import EngineEvent, Hit, IncidentHit
from siem.engine.rules import PatternRule, Ruleset, SequenceRule, ThresholdRule

log = logging.getLogger(__name__)

BATCH = 1000


class EngineStore(Protocol):
    def load_checkpoint(self) -> int: ...
    def fetch_events(self, after_id: int, limit: int) -> list[EngineEvent]: ...
    def warmup_events(self, upto_id: int, span: timedelta) -> list[EngineEvent]: ...
    def recent_alerts(
        self, rule_ids: set[str], since: datetime
    ) -> list[tuple[str, str, datetime]]: ...
    def commit(
        self,
        last_event_id: int,
        hits: list[tuple[Hit, ThresholdRule | PatternRule]],
        incidents: list[tuple[IncidentHit, SequenceRule]],
    ) -> None: ...


class Engine:
    def __init__(self, ruleset: Ruleset, store: EngineStore) -> None:
        self.ruleset = ruleset
        self.store = store
        self.detector = Detector(ruleset)
        self.correlator = Correlator(ruleset.correlations)
        self.position = store.load_checkpoint()
        self._warm_up()

    def _warm_up(self) -> None:
        # As janelas vivem na memória. Depois de um reinício, reprocessa o último
        # minuto já avaliado (sem gravar nada) para não perder uma força bruta que
        # estava no meio da janela.
        if self.position == 0:
            return
        replay = self.store.warmup_events(self.position, self.ruleset.max_window)
        for ev in replay:
            self.detector.process(ev)
        correlations = self.ruleset.correlations
        if replay and correlations:
            since = replay[-1].ts - max(c.within for c in correlations)
            first: set[str] = set().union(*(c.first for c in correlations))
            for rule_id, ip, ts in self.store.recent_alerts(first, since):
                self.correlator.remember(rule_id, ip, ts)
        log.info("aquecido com %d eventos a partir do id %d", len(replay), self.position)

    def poll(self) -> int:
        events = self.store.fetch_events(self.position, BATCH)
        if not events:
            return 0
        hits: list[tuple[Hit, ThresholdRule | PatternRule]] = []
        incidents: list[tuple[IncidentHit, SequenceRule]] = []
        correlations = {c.id: c for c in self.ruleset.correlations}
        for ev in events:
            for hit in self.detector.process(ev):
                hits.append((hit, self.ruleset.get(hit.rule_id)))
                for inc in self.correlator.process(hit):
                    incidents.append((inc, correlations[inc.correlation_id]))
        self.store.commit(events[-1].id, hits, incidents)
        self.position = events[-1].id
        self.detector.prune(events[-1].ts)
        self.correlator.prune(events[-1].ts)
        if hits:
            log.info("%d disparo(s), %d incidente(s)", len(hits), len(incidents))
        return len(events)
