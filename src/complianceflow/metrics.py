"""Métricas TP/FP del motor con el laboratorio de Acme Andina (sin Docker).

1. Ambiente bueno: nada debe fallar (cada falla es un falso positivo).
2. Ambiente con las 22 brechas: deben fallar exactamente las verificaciones esperadas.
3. Cada brecha sola sobre el ambiente bueno: debe fallar solo lo suyo (prueba de que cada verificación mira lo correcto).
4. Evidencia faltante o dañada: debe dar `error`, nunca `pass` (falla cerrada).
"""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

from . import lab
from .engine import Catalog, evaluate, failing, load_catalog


def compute(catalog: Catalog | None = None) -> dict:
    cat = catalog or load_catalog()
    all_checks = {k["id"] for c in cat.controls for k in c.get("checks", [])}
    tp = fp = fn = tn = 0
    single = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        good = failing(evaluate(lab.write(lab.build(), tmp / "bien"), cat))
        fp += len(good)
        tn += len(all_checks) - len(good)
        exp = lab.expected_failures(lab.GAPS)
        got = failing(evaluate(lab.write(lab.build(lab.GAPS), tmp / "brechas"), cat))
        tp += len(exp & got)
        fp += len(got - exp)
        fn += len(exp - got)
        tn += len(all_checks - exp - got)
        for g in lab.GAPS:
            f = failing(evaluate(lab.write(lab.build([g]), tmp / g.id), cat))
            single.append({"gap": g.id, "description": g.description, "expected": sorted(g.fails), "got": sorted(f),
                           "ok": f == set(g.fails)})
        # falla cerrada: evidencia faltante y evidencia con otra forma
        broken = lab.write(lab.build(), tmp / "rota")
        (broken / "backups/backups.json").unlink()
        (broken / "iam/users.json").write_text(json.dumps({"usuarios": []}), encoding="utf-8")
        rep = evaluate(broken, cat)
        errors = {c["id"]: c["status"] for c in rep["checks"] if c["id"].startswith(("BCK-01", "IAM-0"))}
    fail_closed = all(s == "error" for s in errors.values()) and len(errors) == 7
    return {"checks": len(all_checks), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(tp / (tp + fp), 3) if tp + fp else 0.0, "recall": round(tp / (tp + fn), 3) if tp + fn else 0.0,
            "false_positives_in_good": sorted(good), "missed": sorted(exp - got), "unexpected": sorted(got - exp),
            "single_gap": single, "single_gap_ok": sum(s["ok"] for s in single), "gaps": len(lab.GAPS),
            "fail_closed": fail_closed, "fail_closed_detail": errors}


def passed(m: dict) -> bool:
    return m["fp"] == 0 and m["fn"] == 0 and m["single_gap_ok"] == m["gaps"] and m["fail_closed"]
