"""Motor de ComplianceFlow: lee el catálogo, corre cada verificación sobre la evidencia y arma el resultado por control y
por requisito de cada marco. Todo depende solo de la carpeta de evidencia y de su fecha de corte (meta.json → as_of),
así que el mismo ambiente da siempre el mismo resultado.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path

import yaml

from .checks import CHECKS, Ctx

HOME = Path(os.environ.get("COMPLIANCEFLOW_HOME", Path(__file__).resolve().parents[2]))
STATUS_ORDER = {"fail": 0, "error": 1, "manual": 2, "excepcion": 3, "pass": 4}


class CatalogError(ValueError):
    pass


@dataclass
class Catalog:
    frameworks: dict
    controls: list[dict]
    holidays: set[date]
    adequate: set[str]


def load_catalog(directory: Path | str | None = None) -> Catalog:
    d = Path(directory or HOME / "catalog")
    fw = yaml.safe_load((d / "frameworks.yml").read_text(encoding="utf-8"))["frameworks"]
    controls = yaml.safe_load((d / "controls.yml").read_text(encoding="utf-8"))["controls"]
    hol = yaml.safe_load((d / "festivos_co.yml").read_text(encoding="utf-8")) or {}
    adequate = set(yaml.safe_load((d / "paises_adecuados.yml").read_text(encoding="utf-8"))["countries"])
    seen_c, seen_k = set(), set()
    for c in controls:
        if c["id"] in seen_c:
            raise CatalogError(f"control repetido: {c['id']}")
        seen_c.add(c["id"])
        for f, reqs in c["maps"].items():
            if f not in fw:
                raise CatalogError(f"{c['id']}: marco desconocido {f}")
            for r in reqs:
                if r not in fw[f]["requirements"]:
                    raise CatalogError(f"{c['id']}: el requisito {f}/{r} no está en frameworks.yml")
        if not c.get("checks") and not c.get("manual"):
            raise CatalogError(f"{c['id']}: no tiene verificaciones ni evidencia manual")
        for k in c.get("checks", []):
            if k["check"] not in CHECKS:
                raise CatalogError(f"{k['id']}: verificación desconocida {k['check']}")
            if k["id"] in seen_k:
                raise CatalogError(f"verificación repetida: {k['id']}")
            seen_k.add(k["id"])
    holidays = {d if isinstance(d, date) else date.fromisoformat(str(d)) for ds in hol.values() for d in ds}
    return Catalog(fw, controls, holidays, adequate)


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def evaluate(evidence_dir: Path | str, catalog: Catalog | None = None, exceptions: dict[str, dict] | None = None,
             manual: dict[str, dict] | None = None) -> dict:
    """exceptions: {id_de_verificación: {...}} riesgos aceptados vigentes. manual: {id_de_control: {...}} evidencia manual."""
    cat = catalog or load_catalog()
    root = Path(evidence_dir).resolve()
    meta = json.loads((root / "meta.json").read_text(encoding="utf-8"))
    as_of = date.fromisoformat(meta["as_of"])
    exceptions, manual = exceptions or {}, manual or {}
    cache: dict[str, object] = {}

    def read(rel: str):
        p = (root / rel).resolve()
        if root not in p.parents:
            raise ValueError(f"ruta fuera de la carpeta de evidencia: {rel}")
        if rel not in cache:
            text = p.read_text(encoding="utf-8")
            cache[rel] = json.loads(text) if rel.endswith(".json") else text
        return cache[rel]

    ctx = Ctx(as_of, cat.holidays, cat.adequate, read)
    evidence: dict[str, dict] = {}
    checks, controls = [], []
    for c in cat.controls:
        results = []
        for k in c.get("checks", []):
            sources = [k["source"]] + [v for v in (k.get("params") or {}).values() if isinstance(v, str) and "/" in v]
            for rel in sources:
                p = root / rel
                if rel not in evidence and p.is_file():
                    evidence[rel] = {"path": rel, "sha256": _sha256(p), "bytes": p.stat().st_size}
            try:
                status, summary, details = CHECKS[k["check"]](read(k["source"]), k.get("params") or {}, ctx)
            except FileNotFoundError as e:
                status, summary, details = "error", f"Falta la evidencia: {Path(e.filename or k['source']).name}", []
            except (KeyError, TypeError, ValueError, AttributeError, IndexError) as e:
                status, summary, details = "error", f"La evidencia no tiene la forma esperada ({type(e).__name__}: {e})", []
            exc = exceptions.get(k["id"])
            if status == "fail" and exc:
                status, summary = "excepcion", f"{summary} — riesgo aceptado por {exc.get('approved_by')} hasta {exc.get('expires_on')}"
            r = {"id": k["id"], "control": c["id"], "title": k["title"], "check": k["check"], "status": status,
                 "summary": summary, "details": details[:50], "evidence": sources}
            results.append(r)
            checks.append(r)
        if c.get("manual"):
            m = manual.get(c["id"])
            ok = bool(m) and (as_of - date.fromisoformat(m["date"])).days <= c["manual"]["every_days"]
            results.append({"id": f"{c['id']}.manual", "control": c["id"], "title": c["manual"]["evidence"],
                            "check": "manual", "status": "pass" if ok else "manual",
                            "summary": f"Documento {m['document']} del {m['date']}" if ok else
                            f"Pendiente: {c['manual']['evidence']} (responsable: {c['manual']['owner']})",
                            "details": [], "evidence": []})
            checks.append(results[-1])
        status = min((r["status"] for r in results), key=STATUS_ORDER.get)
        controls.append({"id": c["id"], "title": c["title"], "status": status, "maps": c["maps"],
                         "checks": [r["id"] for r in results]})

    by_control = {c["id"]: c for c in controls}
    frameworks = {}
    for f, spec in cat.frameworks.items():
        reqs = []
        for rid, title in spec["requirements"].items():
            mapped = [c["id"] for c in cat.controls if rid in c["maps"].get(f, [])]
            statuses = [by_control[m]["status"] for m in mapped]
            st = "sin_control" if not mapped else min(statuses, key=STATUS_ORDER.get)
            reqs.append({"id": rid, "title": title, "controls": mapped, "status": st})
        count = {s: sum(r["status"] == s for r in reqs) for s in ("pass", "fail", "error", "manual", "excepcion", "sin_control")}
        frameworks[f] = {"name": spec["name"], "requirements": reqs, "count": count,
                         "pass_rate": round(count["pass"] / len(reqs), 3) if reqs else 0.0}
    totals = {s: sum(c["status"] == s for c in checks) for s in STATUS_ORDER}
    return {"meta": meta, "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "totals": totals, "checks": checks, "controls": controls, "frameworks": frameworks,
            "evidence": sorted(evidence.values(), key=lambda e: e["path"])}


def failing(report: dict) -> set[str]:
    return {c["id"] for c in report["checks"] if c["status"] in ("fail", "error")}
