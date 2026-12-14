"""Tipos que circulam no motor."""

from __future__ import annotations

from dataclasses import dataclass, fields
from datetime import datetime


@dataclass(frozen=True, slots=True)
class EngineEvent:
    """O recorte de `events` que as regras enxergam."""

    id: int
    ts: datetime
    source_ip: str
    http_method: str
    url_path: str
    url_original: str
    url_decoded: str
    url_decoded2: str
    status: int
    user_agent: str


EVENT_FIELDS = frozenset(f.name for f in fields(EngineEvent))


@dataclass(frozen=True, slots=True)
class Hit:
    rule_id: str
    source_ip: str
    ts: datetime
    event_id: int


@dataclass(frozen=True, slots=True)
class IncidentHit:
    correlation_id: str
    source_ip: str
    ts: datetime
    event_id: int
