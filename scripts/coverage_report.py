"""Gera reports/coverage.md a partir do que os cenários de ataque produziram no banco.

Para cada cenário (lab/attacker/scenarios/<nome>/expected.yml) compara o que se espera
detectar com o que o motor realmente levantou, mede o tempo até o primeiro alerta e conta
falsos positivos no tráfego do simulador.

As janelas de tempo de cada cenário vêm de reports/attack-run.json, escrito pelo
orquestrador (lab/attacker/run.py). Sem esse arquivo, o relatório ainda roda, mas sem
tempo-até-o-alerta.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import psycopg
import yaml

ROOT = Path(__file__).resolve().parent.parent
SCENARIOS = ROOT / "lab" / "attacker" / "scenarios"
RUN_FILE = ROOT / "reports" / "attack-run.json"
OUT = ROOT / "reports" / "coverage.md"

ATTACKER_IP = os.environ.get("ATTACKER_IP", "10.77.0.66")
SIMULATOR_CIDR = os.environ.get("SIMULATOR_CIDR", "10.77.0.11/32,10.77.0.12/32,10.77.0.13/32")
# Folga no fim da janela pelo horário do evento. Precisa ser menor que a pausa entre
# cenários (2 s em lab/attacker/run.py), senão o disparo de um cai na janela do anterior.
SLACK = timedelta(seconds=1)


@dataclass
class Scenario:
    name: str
    tool: str
    description: str
    expected_rules: set[str]
    expected_incident: str | None


def load_scenarios() -> list[Scenario]:
    scenarios: list[Scenario] = []
    for path in sorted(SCENARIOS.glob("*/expected.yml")):
        data: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8"))
        expect = data.get("expect", {})
        scenarios.append(
            Scenario(
                name=data["scenario"],
                tool=data.get("tool", ""),
                description=data.get("description", ""),
                expected_rules=set(expect.get("rules", [])),
                expected_incident=expect.get("incident"),
            )
        )
    return scenarios


def load_runs() -> dict[str, dict[str, str]]:
    if not RUN_FILE.exists():
        return {}
    runs: dict[str, dict[str, str]] = json.loads(RUN_FILE.read_text(encoding="utf-8"))
    return runs


def connect() -> psycopg.Connection[tuple[Any, ...]]:
    return psycopg.connect(
        host=os.environ.get("POSTGRES_HOST", "db"),
        dbname=os.environ.get("POSTGRES_DB", "siem"),
        user=os.environ["POSTGRES_USER"],
        password=os.environ["POSTGRES_PASSWORD"],
        autocommit=True,
    )


def parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value)


# Pelos disparos, não por alerts.last_seen: um alerta aberto é reaproveitado pelos cenários
# seguintes, e o last_seen dele sai da janela do cenário que o abriu. Sem janela (sem
# attack-run.json), start é nulo e vale qualquer disparo.


def alerts_in_window(
    conn: psycopg.Connection[tuple[Any, ...]], start: datetime | None, end: datetime | None
) -> list[tuple[str, datetime]]:
    """(regra, quando o motor gravou) de cada disparo contra o atacante na janela."""
    rows = conn.execute(
        "SELECT a.rule_id, h.created_at FROM alert_hits h JOIN alerts a ON a.id = h.alert_id"
        " WHERE a.source_ip = %(ip)s::inet"
        " AND (%(start)s::timestamptz IS NULL OR h.ts BETWEEN %(start)s AND %(end)s)",
        {"ip": ATTACKER_IP, "start": start, "end": end + SLACK if end else None},
    ).fetchall()
    return [(str(r[0]), r[1]) for r in rows]


def incident_fired(
    conn: psycopg.Connection[tuple[Any, ...]],
    correlation_id: str,
    start: datetime | None,
    end: datetime | None,
) -> bool:
    row = conn.execute(
        "SELECT 1 FROM incident_hits h JOIN incidents i ON i.id = h.incident_id"
        " WHERE i.source_ip = %(ip)s::inet AND i.correlation_id = %(id)s"
        " AND (%(start)s::timestamptz IS NULL OR h.ts BETWEEN %(start)s AND %(end)s)"
        " LIMIT 1",
        {
            "ip": ATTACKER_IP,
            "id": correlation_id,
            "start": start,
            "end": end + SLACK if end else None,
        },
    ).fetchone()
    return row is not None


def false_positives(conn: psycopg.Connection[tuple[Any, ...]]) -> int:
    cidrs = SIMULATOR_CIDR.split(",")
    clause = " OR ".join("source_ip << %s::inet" for _ in cidrs)
    row = conn.execute(
        f"SELECT count(*) FROM alerts WHERE {clause}",  # noqa: S608  (clause é fixo)
        tuple(cidrs),
    ).fetchone()
    return int(row[0]) if row else 0


def render(scenarios: list[Scenario], rows: list[dict[str, Any]], fps: int) -> str:
    lines = [
        "# Cobertura de detecção",
        "",
        f"Tráfego do atacante: `{ATTACKER_IP}`. "
        f"Falsos positivos contados no tráfego do simulador (`{SIMULATOR_CIDR}`).",
        "",
        "| Cenário | Ferramenta | Esperado | Obtido | Tempo até o alerta | OK |",
        "|---|---|---|---|---|---|",
    ]
    for row in rows:
        lines.append(
            f"| {row['name']} | {row['tool']} | {row['expected']} | {row['obtained']} "
            f"| {row['ttd']} | {row['ok']} |"
        )
    detected = sum(1 for r in rows if r["ok"] == "✅")
    lines += [
        "",
        f"**{detected}/{len(rows)}** cenários detectados como esperado.",
        f"**{fps}** alerta(s) sobre tráfego do simulador (falsos positivos).",
        "",
        f"_Gerado em {datetime.now().astimezone().isoformat(timespec='seconds')}._",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    scenarios = load_scenarios()
    # Sem cenários o relatório sai vazio e sem nenhum ❌: o make e2e passaria sem testar nada.
    if not scenarios:
        print(f"nenhum cenário em {SCENARIOS}", file=sys.stderr)
        return 1
    runs = load_runs()
    rows: list[dict[str, Any]] = []
    with connect() as conn:
        for sc in scenarios:
            run = runs.get(sc.name, {})
            start = parse_ts(run["started"]) if "started" in run else None
            end = parse_ts(run["finished"]) if "finished" in run else None
            fired = alerts_in_window(conn, start, end)
            obtained = {rule for rule, _ in fired}

            expected = set(sc.expected_rules)
            ok = expected.issubset(obtained)
            if sc.expected_incident:
                inc = incident_fired(conn, sc.expected_incident, start, end)
                ok = ok and inc
                obtained_label = sorted(obtained) + ([sc.expected_incident] if inc else [])
            else:
                obtained_label = sorted(obtained)

            if start and fired:
                first = min(ts for _, ts in fired)
                ttd = f"{(first - start).total_seconds():.1f} s"
            else:
                ttd = "—"

            expected_label = sorted(expected) + (
                [sc.expected_incident] if sc.expected_incident else []
            )
            rows.append(
                {
                    "name": sc.name,
                    "tool": sc.tool,
                    "expected": ", ".join(expected_label) or "—",
                    "obtained": ", ".join(obtained_label) or "—",
                    "ttd": ttd,
                    "ok": "✅" if ok else "❌",
                }
            )
        fps = false_positives(conn)

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(render(scenarios, rows, fps), encoding="utf-8")
    print(f"escrito {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
