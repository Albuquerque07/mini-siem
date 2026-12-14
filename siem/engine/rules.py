"""Carrega e valida as regras YAML de rules/."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml

from siem.engine.model import EVENT_FIELDS

SEVERITIES = frozenset({"baixa", "media", "alta", "critica"})
MITRE = re.compile(r"^T[0-9]{4}(\.[0-9]{3})?$")
DURATION = re.compile(r"^([0-9]+)(s|m|h)$")
UNITS = {"s": "seconds", "m": "minutes", "h": "hours"}

Match = dict[str, frozenset[str | int]]


class RuleError(ValueError):
    pass


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: str
    mitre: str
    match: Match


@dataclass(frozen=True)
class ThresholdRule(Rule):
    window: timedelta
    threshold: int
    distinct: str | None


@dataclass(frozen=True)
class PatternRule(Rule):
    fields: tuple[str, ...]
    patterns: tuple[re.Pattern[str], ...]


@dataclass(frozen=True)
class SequenceRule:
    id: str
    name: str
    severity: str
    mitre: tuple[str, ...]
    first: frozenset[str]
    then: frozenset[str]
    within: timedelta


@dataclass(frozen=True)
class Ruleset:
    detections: tuple[ThresholdRule | PatternRule, ...]
    correlations: tuple[SequenceRule, ...]

    def get(self, rule_id: str) -> ThresholdRule | PatternRule:
        for rule in self.detections:
            if rule.id == rule_id:
                return rule
        raise KeyError(rule_id)

    @property
    def max_window(self) -> timedelta:
        windows = [r.window for r in self.detections if isinstance(r, ThresholdRule)]
        return max(windows, default=timedelta(0))


def load_rules(directory: Path) -> Ruleset:
    detections: list[ThresholdRule | PatternRule] = []
    correlations: list[SequenceRule] = []
    for path in sorted(directory.glob("*.yml")):
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise RuleError("o arquivo precisa ser um mapeamento")
            rule = _parse(data)
        except (RuleError, yaml.YAMLError) as err:
            raise RuleError(f"{path.name}: {err}") from None
        if rule.id != path.stem:
            raise RuleError(f"{path.name}: id {rule.id!r} diferente do nome do arquivo")
        if isinstance(rule, SequenceRule):
            correlations.append(rule)
        else:
            detections.append(rule)

    known = {r.id for r in detections}
    for corr in correlations:
        unknown = (corr.first | corr.then) - known
        if unknown:
            raise RuleError(f"{corr.id}: regras inexistentes {sorted(unknown)}")
    return Ruleset(tuple(detections), tuple(correlations))


def _parse(data: dict[str, Any]) -> ThresholdRule | PatternRule | SequenceRule:
    kind = _req(data, "type", str)
    rule_id = _req(data, "id", str)
    name = _req(data, "name", str)
    severity = _req(data, "severity", str)
    if severity not in SEVERITIES:
        raise RuleError(f"severity deve ser uma de {sorted(SEVERITIES)}")

    if kind == "sequence":
        mitre = tuple(_req(data, "mitre", list))
        for technique in mitre:
            _check_mitre(technique)
        return SequenceRule(
            id=rule_id,
            name=name,
            severity=severity,
            mitre=mitre,
            first=frozenset(_req(data, "first", list)),
            then=frozenset(_req(data, "then", list)),
            within=_duration(_req(data, "within", str)),
        )

    mitre_one = _req(data, "mitre", str)
    _check_mitre(mitre_one)
    match = _match(data.get("match", {}))

    if kind == "threshold":
        distinct = data.get("distinct")
        if distinct is not None and distinct not in EVENT_FIELDS:
            raise RuleError(f"distinct: campo desconhecido {distinct!r}")
        threshold = _req(data, "threshold", int)
        if threshold < 1:
            raise RuleError("threshold deve ser >= 1")
        return ThresholdRule(
            id=rule_id,
            name=name,
            severity=severity,
            mitre=mitre_one,
            match=match,
            window=_duration(_req(data, "window", str)),
            threshold=threshold,
            distinct=distinct,
        )

    if kind == "pattern":
        fields = tuple(_req(data, "fields", list))
        for field in fields:
            if field not in EVENT_FIELDS:
                raise RuleError(f"fields: campo desconhecido {field!r}")
        try:
            patterns = tuple(re.compile(p, re.IGNORECASE) for p in _req(data, "patterns", list))
        except re.error as err:
            raise RuleError(f"regex inválida: {err}") from None
        return PatternRule(
            id=rule_id,
            name=name,
            severity=severity,
            mitre=mitre_one,
            match=match,
            fields=fields,
            patterns=patterns,
        )

    raise RuleError(f"type desconhecido: {kind!r}")


def _req(data: dict[str, Any], key: str, kind: type) -> Any:
    value = data.get(key)
    if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
        raise RuleError(f"{key}: obrigatório ({kind.__name__})")
    return value


def _check_mitre(value: object) -> None:
    if not isinstance(value, str) or not MITRE.match(value):
        raise RuleError(f"mitre inválido: {value!r}")


def _duration(text: str) -> timedelta:
    m = DURATION.match(text)
    if not m:
        raise RuleError(f"duração inválida: {text!r} (use 30s, 5m, 1h)")
    return timedelta(**{UNITS[m.group(2)]: int(m.group(1))})


def _match(raw: object) -> Match:
    if not isinstance(raw, dict):
        raise RuleError("match deve ser um mapeamento")
    result: Match = {}
    for field, value in raw.items():
        if field not in EVENT_FIELDS:
            raise RuleError(f"match: campo desconhecido {field!r}")
        values = value if isinstance(value, list) else [value]
        result[field] = frozenset(values)
    return result
