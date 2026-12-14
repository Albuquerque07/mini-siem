"""Orquestra os cenários de ataque do laboratório e registra quando cada um rodou.

Uso (dentro do contêiner atacante):
    python3 run.py all
    python3 run.py brute-force sqli

Cada cenário é um diretório em scenarios/ com um run.sh, executado contra TARGET
(o nginx do laboratório). Os tempos de início e fim vão para reports/attack-run.json,
que o scripts/coverage_report.py usa para medir o tempo até o alerta.

Escopo: o único alvo é a aplicação-isca do laboratório. run.sh recebe TARGET por ambiente
e não deve apontar para nada fora da rede lab.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCENARIOS = HERE / "scenarios"
REPORTS = Path(os.environ.get("REPORTS_DIR", "/reports"))
TARGET = os.environ.get("TARGET", "http://nginx")

# Ordem de execução. recon-then-attack vai por último porque encadeia varredura e ataque.
ORDER = ["scan", "sqli", "brute-force", "nikto", "spike", "recon-then-attack"]


def available() -> list[str]:
    return [p.name for p in sorted(SCENARIOS.iterdir()) if (p / "run.sh").exists()]


def now() -> str:
    return datetime.now(UTC).isoformat()


def run_one(name: str) -> dict[str, str]:
    script = SCENARIOS / name / "run.sh"
    if not script.exists():
        raise SystemExit(f"cenário desconhecido: {name}")
    print(f"\n=== {name} -> {TARGET} ===", flush=True)
    started = now()
    env = {**os.environ, "TARGET": TARGET, "SCENARIO": name}
    subprocess.run(["bash", str(script)], check=False, env=env)  # noqa: S603, S607
    finished = now()
    time.sleep(2)  # deixa o nginx terminar de gravar as últimas linhas
    return {"started": started, "finished": finished, "target": TARGET}


def main() -> int:
    args = sys.argv[1:] or ["all"]
    names = available() if args == ["all"] else args
    ordered = [n for n in ORDER if n in names] + [n for n in names if n not in ORDER]

    REPORTS.mkdir(parents=True, exist_ok=True)
    run_file = REPORTS / "attack-run.json"
    runs: dict[str, dict[str, str]] = {}
    if run_file.exists():
        runs = json.loads(run_file.read_text(encoding="utf-8"))

    for name in ordered:
        runs[name] = run_one(name)
        run_file.write_text(json.dumps(runs, indent=2), encoding="utf-8")

    print(f"\nregistros em {run_file}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
