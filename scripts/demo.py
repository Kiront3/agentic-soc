"""Demo de punta a punta contra la plataforma levantada con `docker compose up`.

Envía las alertas de ejemplo a la API, sigue cada incidente y aprueba (como supervisora) las
acciones que quedan esperando a una persona.

    python scripts/demo.py                       # todas las alertas
    python scripts/demo.py ssh-bruteforce        # una sola
    python scripts/demo.py --no-approve          # deja las aprobaciones pendientes
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import uuid
from pathlib import Path

import httpx

from soc.common.auth import issue_dev_jwt
from soc.common.config import get_settings

ALERTS = Path(__file__).resolve().parent.parent / "data" / "alerts"


def show(state: dict) -> None:
    for entry in state.get("timeline", []):
        print(f"    [{entry['stage']:<21}] {entry['detail']}")
    for action in (state.get("plan") or {}).get("actions", []):
        i = action["intent"]
        by = f" (aprobó {action['approved_by']})" if action.get("approved_by") else ""
        print(f"    · {i['action']}({i['target']}) → {action['status']}{by}: {action['decision']['reason']}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("alerts", nargs="*", help="nombres en data/alerts (por defecto, todas)")
    parser.add_argument("--url", default="http://localhost:8000")
    parser.add_argument("--no-approve", action="store_true")
    parser.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args()

    settings = get_settings()
    analyst = {"Authorization": f"Bearer {issue_dev_jwt(settings, 'ana-analista', ['soc_analyst'])}"}
    approver = {"Authorization": f"Bearer {issue_dev_jwt(settings, 'sup-maria', ['soc_approver'])}"}
    ingest = {"X-Ingest-Token": settings.ingest_token.get_secret_value()}
    names = args.alerts or sorted(p.stem for p in ALERTS.glob("*.json"))

    with httpx.Client(base_url=args.url, timeout=30) as http:
        for name in names:
            alert = json.loads((ALERTS / f"{name}.json").read_text(encoding="utf-8"))
            alert["id"] = f"{alert['id']}-{uuid.uuid4().hex[:6]}"  # id nuevo: cada corrida abre un incidente
            r = http.post("/v1/alerts", json=alert, headers=ingest)
            r.raise_for_status()
            iid = r.json()["incident_id"]
            print(f"\n=== {name} → {iid}")
            deadline, approved = time.time() + args.timeout, False
            state: dict = {}
            while time.time() < deadline:
                r = http.get(f"/v1/incidents/{iid}", headers=analyst)
                state = r.json() if r.status_code == 200 else {}
                if state.get("stage") == "closed":
                    break
                if state.get("stage") == "awaiting_approval" and not approved:
                    if args.no_approve:
                        break
                    print("    … esperando a una persona: aprueba sup-maria")
                    http.post(
                        f"/v1/incidents/{iid}/decision",
                        headers=approver,
                        json={"approve": True, "comment": "aprobado en la demo"},
                    ).raise_for_status()
                    approved = True
                time.sleep(1)
            show(state)
            print(f"    RESULTADO: {state.get('outcome') or state.get('stage') or 'sin respuesta'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
