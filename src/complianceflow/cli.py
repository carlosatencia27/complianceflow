"""Línea de comandos de ComplianceFlow.

  complianceflow run --evidence CARPETA --out SALIDA     evalúa y escribe report.json/.md/.html + paquete de evidencia
  complianceflow verify SALIDA                           comprueba las huellas SHA-256 del paquete
  complianceflow catalog                                 muestra qué controles cubren cada requisito
  complianceflow lab --out CARPETA                       genera los ambientes de Acme Andina (bien y con-brechas)
  complianceflow metrics                                 TP/FP del motor (sale 1 si algo no da)
  complianceflow ci-lab                                  lo que corre el contenedor `lab`: recolecta en vivo, evalúa
                                                         los dos ambientes y sube los resultados al panel
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import httpx

from . import lab
from .collectors import http_headers
from .engine import evaluate, failing, load_catalog
from .report import verify_pack, write_pack


def _summary(r: dict) -> str:
    t = r["totals"]
    fw = " · ".join(f"{f['name'].split(' (')[0]}: {f['count']['pass']}/{len(f['requirements'])}" for f in r["frameworks"].values())
    return f"cumple {t['pass']} · no cumple {t['fail']} · sin evidencia {t['error']} · manual {t['manual']}  |  {fw}"


def _post(api: str, token: str, env: str, report: dict) -> int:
    r = httpx.post(f"{api.rstrip('/')}/api/runs", json={"environment": env, "report": report},
                   headers={"authorization": f"Bearer {token}"}, timeout=30)
    r.raise_for_status()
    return r.json()["id"]


def _api_state(api: str, env: str) -> tuple[dict, dict]:
    """Excepciones vigentes y evidencia manual registradas en el panel para ese ambiente."""
    r = httpx.get(f"{api.rstrip('/')}/api/state", params={"environment": env}, timeout=30)
    r.raise_for_status()
    d = r.json()
    return d["exceptions"], d["manual"]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="complianceflow", description="Cumplimiento como código: ISO 27001, NIST CSF y Ley 1581")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run")
    p.add_argument("--evidence", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--fail-on", choices=["fail", "never"], default="fail", help="salir con 2 si algo no cumple")
    p = sub.add_parser("verify")
    p.add_argument("out")
    sub.add_parser("catalog")
    p = sub.add_parser("lab")
    p.add_argument("--out", default="lab-out")
    sub.add_parser("metrics")
    p = sub.add_parser("ci-lab")
    p.add_argument("--api", default=os.environ.get("LAB_API", "http://api:8000"))
    p.add_argument("--work", default=os.environ.get("LAB_WORK", "/tmp/complianceflow"))
    p.add_argument("--web-bien", default=os.environ.get("LAB_WEB_BIEN", "http://acme-web-bien:8080/"))
    p.add_argument("--web-brechas", default=os.environ.get("LAB_WEB_BRECHAS", "http://acme-web-brechas:8080/"))
    p.add_argument("--secrets", default="/run/lab-secrets")
    a = ap.parse_args(argv)

    if a.cmd == "run":
        rep = write_pack(evaluate(a.evidence), a.evidence, a.out)
        print(_summary(rep))
        for c in rep["checks"]:
            if c["status"] in ("fail", "error"):
                print(f"  ✘ {c['id']} {c['summary']}")
        print(f"reporte en {a.out}/report.html · huella del paquete {rep['pack_sha256']}")
        return 2 if a.fail_on == "fail" and failing(rep) else 0
    if a.cmd == "verify":
        bad = verify_pack(a.out)
        print("paquete íntegro" if not bad else "ARCHIVOS ALTERADOS: " + ", ".join(bad))
        return 0 if not bad else 1
    if a.cmd == "catalog":
        cat = load_catalog()
        for f in cat.frameworks.values():
            print(f"\n{f['name']}")
            for rid, title in f["requirements"].items():
                ctrls = [c["id"] for c in cat.controls if rid in sum(c["maps"].values(), [])]
                print(f"  {rid:16} {title[:60]:60} {', '.join(ctrls) or '—'}")
        return 0
    if a.cmd == "lab":
        lab.write(lab.build(), Path(a.out) / "bien")
        lab.write(lab.build(lab.GAPS), Path(a.out) / "con-brechas")
        print(f"ambientes en {a.out}/bien y {a.out}/con-brechas ({len(lab.GAPS)} brechas sembradas)")
        return 0
    if a.cmd == "metrics":
        from .metrics import compute, passed
        m = compute()
        print(json.dumps({k: v for k, v in m.items() if k != "single_gap"}, ensure_ascii=False, indent=2))
        print(f"brechas solas que fallan solo en lo suyo: {m['single_gap_ok']} de {m['gaps']}")
        ok = passed(m)
        print("RESULTADO:", "cumple" if ok else "NO cumple")
        return 0 if ok else 1

    # ci-lab
    token = Path(a.secrets, "ingest").read_text(encoding="utf-8").strip()
    work, problems = Path(a.work), []
    envs = {"bien": (lab.build(), a.web_bien, set()),
            "con-brechas": (lab.build(lab.GAPS), a.web_brechas, lab.expected_failures(lab.GAPS))}
    for env, (snap, web, expected) in envs.items():
        d = lab.write(snap, work / env / "evidencia")
        h = http_headers(web, d, public_url="https://tienda.acme-andina.test")
        exceptions, manual = _api_state(a.api, env)
        rep = write_pack(evaluate(d, exceptions=exceptions, manual=manual), d, work / env / "reporte")
        rid = _post(a.api, token, env, rep)
        print(f"\n== {env} (cabeceras en vivo de {web}: {h['status']}) ==\n  {_summary(rep)}\n  subido al panel: corrida {rid}")
        got = failing(rep)
        excepted = {c["id"] for c in rep["checks"] if c["status"] == "excepcion"}
        if got != expected - excepted:
            problems.append(f"{env}: faltan {sorted(expected - excepted - got)}, sobran {sorted(got - expected)}")
        if verify_pack(work / env / "reporte"):
            problems.append(f"{env}: el paquete de evidencia no verifica")
    for pr in problems:
        print("  PROBLEMA:", pr)
    print("\nlaboratorio: todo dio lo esperado" if not problems else "\nlaboratorio: hay problemas")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
