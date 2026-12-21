"""Evidencia sintética de Acme Andina (empresa ficticia) para el laboratorio y las métricas.

`build_good()` arma un ambiente que cumple todo. Cada brecha de GAPS es un cambio pequeño sobre ese ambiente y dice qué
verificaciones deben fallar. "con-brechas" = el ambiente bueno con todas las brechas aplicadas. Así se puede medir:
  - en el ambiente bueno nada debe fallar (falsos positivos),
  - con todas las brechas deben fallar exactamente las esperadas,
  - y cada brecha sola debe hacer fallar solo lo suyo.
Nombres, cédulas y correos son inventados; los correos usan el dominio reservado .test.
"""
from __future__ import annotations

import copy
import csv
import io
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

AS_OF = "2026-12-15"
Snapshot = dict[str, object]  # ruta relativa → contenido (dict/list para JSON, str para CSV)


def _users() -> list[dict]:
    rows = [  # usuario, área, admin, último ingreso
        ("camila.rojas", "Seguridad", True, "2026-12-14"), ("andres.mejia", "Tecnología", True, "2026-12-15"),
        ("soporte.ti", "Tecnología", True, "2026-12-12"), ("laura.pineda", "Seguridad", False, "2026-12-15"),
        ("juan.ortiz", "Ventas", False, "2026-12-11"), ("maria.lopez", "Servicio al cliente", False, "2026-12-15"),
        ("diego.cano", "Servicio al cliente", False, "2026-12-14"), ("sofia.ramirez", "Finanzas", False, "2026-12-10"),
        ("valentina.ruiz", "Mercadeo", False, "2026-12-09"), ("carlos.vega", "Logística", False, "2026-12-13"),
        ("natalia.gil", "Jurídica", False, "2026-12-01"), ("contratista.bi", "Analítica", False, "2026-11-20"),
    ]
    users = [{"user": u, "department": d, "admin": a, "mfa": True, "status": "active", "last_login": ll,
              "departed_on": None} for u, d, a, ll in rows]
    users.append({"user": "pedro.salas", "department": "Ventas", "admin": False, "mfa": True, "status": "disabled",
                  "last_login": "2026-10-29", "departed_on": "2026-10-30"})
    return users


def _customers() -> tuple[str, str]:
    ids = [f"CLI-{n:04d}" for n in range(1, 41)]
    cust = io.StringIO()
    w = csv.writer(cust, lineterminator="\n")
    w.writerow(["customer_id", "segment", "created_on"])
    for i, c in enumerate(ids):
        w.writerow([c, "persona" if i % 4 else "empresa", f"2026-{1 + i % 11:02d}-{1 + i % 27:02d}"])
    cons = io.StringIO()
    w = csv.writer(cons, lineterminator="\n")
    w.writerow(["customer_id", "authorized_on", "channel", "purposes", "policy_version"])
    for i, c in enumerate(ids):
        w.writerow([c, f"2026-{1 + i % 11:02d}-{1 + i % 27:02d}", ["web", "tienda", "call center"][i % 3],
                    "ventas;envios;servicio", "PTD-2026-01"])
    return cust.getvalue(), cons.getvalue()


def _requests() -> str:
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(["request_id", "type", "received_on", "answered_on", "customer_id"])
    rows = [("SOL-101", "consulta", "2026-09-01", "2026-09-08"), ("SOL-102", "reclamo", "2026-09-14", "2026-09-30"),
            ("SOL-103", "consulta", "2026-10-05", "2026-10-15"), ("SOL-104", "reclamo", "2026-10-19", "2026-11-04"),
            ("SOL-105", "consulta", "2026-11-03", "2026-11-13"), ("SOL-106", "reclamo", "2026-11-18", "2026-12-07"),
            ("SOL-107", "consulta", "2026-12-07", None)]
    for i, (rid, t, rec, ans) in enumerate(rows):
        w.writerow([rid, t, rec, ans or "", f"CLI-{i + 3:04d}"])
    return out.getvalue()


def build_good() -> Snapshot:
    customers, consents = _customers()
    admins = [u["user"] for u in _users() if u["admin"] and u["status"] == "active"]
    return {
        "meta.json": {"company": "Acme Andina S.A.S. (ficticia)", "as_of": AS_OF,
                      "note": "Evidencia sintética exportada de los sistemas del laboratorio"},
        "iam/users.json": {"source": "Proveedor de identidad (exportación)", "exported_at": f"{AS_OF}T06:00:00Z",
                           "users": _users()},
        "iam/access_review.json": {"last_review": "2026-11-28", "approved_by": "camila.rojas",
                                   "reviewed_admins": admins},
        "cloud/storage.json": {"buckets": [
            {"name": "acme-crm-exports", "encrypted": True, "public": False, "personal_data": True},
            {"name": "acme-facturas", "encrypted": True, "public": False, "personal_data": True},
            {"name": "acme-sitio-estatico", "encrypted": True, "public": True, "personal_data": False},
            {"name": "acme-backups", "encrypted": True, "public": False, "personal_data": True}]},
        "db/postgres.json": {"instances": [
            {"name": "crm", "ssl": "on", "ssl_min_protocol_version": "TLSv1.2", "password_encryption": "scram-sha-256",
             "hostssl_only": True},
            {"name": "tienda", "ssl": "on", "ssl_min_protocol_version": "TLSv1.2", "password_encryption": "scram-sha-256",
             "hostssl_only": True}]},
        "web/headers.json": {"url": "https://tienda.acme-andina.test", "status": 200, "collected_at": f"{AS_OF}T06:05:00Z",
                             "headers": {"strict-transport-security": "max-age=31536000; includeSubDomains",
                                         "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                                         "x-content-type-options": "nosniff", "server": "nginx"}},
        "backups/backups.json": {"databases": [
            {"name": "crm", "last_success": "2026-12-15T02:10:00Z", "last_restore_test": "2026-11-20", "restore_ok": True},
            {"name": "tienda", "last_success": "2026-12-15T02:40:00Z", "last_restore_test": "2026-10-30", "restore_ok": True}]},
        "vuln/trivy.json": {"SchemaVersion": 2, "ArtifactName": "acme-tienda:2026.12", "Results": [
            {"Target": "requirements.txt", "Vulnerabilities": [
                {"VulnerabilityID": "CVE-2026-1001", "PkgName": "ejemplo-http", "Severity": "HIGH", "FixedVersion": "2.4.1",
                 "PublishedDate": "2026-12-01T00:00:00Z"},
                {"VulnerabilityID": "CVE-2026-1002", "PkgName": "ejemplo-xml", "Severity": "MEDIUM", "FixedVersion": "1.9.0",
                 "PublishedDate": "2026-08-10T00:00:00Z"},
                {"VulnerabilityID": "CVE-2026-1003", "PkgName": "ejemplo-img", "Severity": "CRITICAL", "FixedVersion": "",
                 "PublishedDate": "2026-09-01T00:00:00Z"}]}]},
        "logging/config.json": {"siem": "SIEM del laboratorio", "sources": [
            {"system": "tienda-web", "forwarding": True, "retention_days": 365},
            {"system": "crm", "forwarding": True, "retention_days": 365},
            {"system": "proveedor-identidad", "forwarding": True, "retention_days": 400},
            {"system": "firewall", "forwarding": True, "retention_days": 180}]},
        "sdlc/repos.json": {"repos": [
            {"name": "acme-tienda", "default_branch": "main", "protected": True, "required_reviews": 1,
             "allow_force_push": False, "ci_security_scan": True},
            {"name": "acme-crm", "default_branch": "main", "protected": True, "required_reviews": 2,
             "allow_force_push": False, "ci_security_scan": True},
            {"name": "acme-infra", "default_branch": "main", "protected": True, "required_reviews": 1,
             "allow_force_push": False, "ci_security_scan": True}]},
        "privacy/inventory.json": {"databases": [
            {"name": "crm", "personal_data": True, "rnbd_registered": True, "rnbd_updated_on": "2026-03-20",
             "retention_days": 1825, "oldest_record": "2022-01-10"},
            {"name": "tienda", "personal_data": True, "rnbd_registered": True, "rnbd_updated_on": "2026-03-20",
             "retention_days": 1825, "oldest_record": "2023-05-02"},
            {"name": "postulantes", "personal_data": True, "rnbd_registered": True, "rnbd_updated_on": "2026-03-20",
             "retention_days": 365, "oldest_record": "2026-01-15"},
            {"name": "catalogo", "personal_data": False, "rnbd_registered": False, "rnbd_updated_on": None,
             "retention_days": None, "oldest_record": "2020-01-01"}]},
        "privacy/customers.csv": customers,
        "privacy/consents.csv": consents,
        "privacy/requests.csv": _requests(),
        "privacy/transfers.json": {"transfers": [
            {"recipient": "Proveedor de nube (región Virginia)", "country": "Estados Unidos", "data": "crm, tienda",
             "basis": None},
            {"recipient": "Pasarela de pagos", "country": "España", "data": "facturación", "basis": None}]},
        "ir/incidents.json": {"plan": {"version": "PRI-2026", "last_tabletop": "2026-06-18"}, "incidents": [
            {"id": "INC-2026-007", "personal_data": True, "detected_on": "2026-08-03", "reported_to_sic_on": "2026-08-12"},
            {"id": "INC-2026-011", "personal_data": False, "detected_on": "2026-10-21", "reported_to_sic_on": None}]},
    }


def _user(s: Snapshot, name: str) -> dict:
    return next(u for u in s["iam/users.json"]["users"] if u["user"] == name)


def _csv_drop(text: str, ids: set[str]) -> str:
    lines = text.splitlines(keepends=True)
    return "".join([lines[0]] + [ln for ln in lines[1:] if ln.split(",")[0] not in ids])


@dataclass
class Gap:
    id: str
    description: str
    fails: list[str]
    apply: Callable[[Snapshot], None] = field(repr=False)


def _set(path: str, fn: Callable[[dict], None]) -> Callable[[Snapshot], None]:
    return lambda s: fn(s[path])


GAPS: list[Gap] = [
    Gap("G01", "Una cuenta administrativa sin MFA", ["IAM-01.a", "IAM-02.a"],
        lambda s: _user(s, "soporte.ti").update(mfa=False)),
    Gap("G02", "Una persona de ventas sin MFA", ["IAM-02.a"], lambda s: _user(s, "juan.ortiz").update(mfa=False)),
    Gap("G03", "Un exempleado conserva su cuenta activa", ["IAM-03.a"],
        lambda s: _user(s, "pedro.salas").update(status="active")),
    Gap("G04", "Un contratista sin ingresar desde julio sigue activo", ["IAM-03.b"],
        lambda s: _user(s, "contratista.bi").update(last_login="2026-07-01")),
    Gap("G05", "La revisión de accesos tiene más de 90 días", ["IAM-04.a"],
        _set("iam/access_review.json", lambda d: d.update(last_review="2026-08-01"))),
    Gap("G06", "Un bucket sin cifrado", ["DAT-01.a"],
        _set("cloud/storage.json", lambda d: d["buckets"][1].update(encrypted=False))),
    Gap("G07", "Un bucket con datos personales es público", ["DAT-01.b"],
        _set("cloud/storage.json", lambda d: d["buckets"][0].update(public=True))),
    Gap("G08", "La base del CRM acepta conexiones sin TLS", ["DAT-02.a"],
        _set("db/postgres.json", lambda d: d["instances"][0].update(ssl="off", hostssl_only=False))),
    Gap("G09", "La tienda no envía HSTS ni CSP y anuncia la versión del servidor", ["WEB-01.a"],
        _set("web/headers.json", lambda d: d.update(headers={"server": "nginx/1.29.1", "x-content-type-options": "nosniff"}))),
    Gap("G10", "La copia del CRM falla hace tres días", ["BCK-01.a"],
        _set("backups/backups.json", lambda d: d["databases"][0].update(last_success="2026-12-12T02:10:00Z"))),
    Gap("G11", "Nunca se probó restaurar la base de la tienda este semestre", ["BCK-01.b"],
        _set("backups/backups.json", lambda d: d["databases"][1].update(last_restore_test="2026-05-02"))),
    Gap("G12", "Una vulnerabilidad crítica con arreglo lleva 30 días sin corregir", ["VUL-01.a"],
        _set("vuln/trivy.json", lambda d: d["Results"][0]["Vulnerabilities"].append(
            {"VulnerabilityID": "CVE-2026-2001", "PkgName": "ejemplo-auth", "Severity": "CRITICAL", "FixedVersion": "3.1.2",
             "PublishedDate": "2026-11-15T00:00:00Z"}))),
    Gap("G13", "El firewall conserva logs solo 30 días", ["LOG-01.a"],
        _set("logging/config.json", lambda d: d["sources"][3].update(retention_days=30))),
    Gap("G14", "Un repositorio permite push directo a main", ["DEV-01.a"],
        _set("sdlc/repos.json", lambda d: d["repos"][2].update(protected=False, required_reviews=0))),
    Gap("G15", "Un repositorio no corre escaneo de seguridad", ["DEV-01.b"],
        _set("sdlc/repos.json", lambda d: d["repos"][1].update(ci_security_scan=False))),
    Gap("G16", "La base de postulantes no está inscrita en el RNBD", ["PRIV-01.a"],
        _set("privacy/inventory.json", lambda d: d["databases"][2].update(rnbd_registered=False, rnbd_updated_on=None))),
    Gap("G17", "Tres clientes sin autorización registrada", ["PRIV-02.a"],
        lambda s: s.update({"privacy/consents.csv": _csv_drop(s["privacy/consents.csv"], {"CLI-0007", "CLI-0019", "CLI-0033"})})),
    Gap("G18", "Un reclamo respondido en más de 15 días hábiles", ["PRIV-03.a"],
        lambda s: s.update({"privacy/requests.csv": s["privacy/requests.csv"].replace(
            "SOL-104,reclamo,2026-10-19,2026-11-04", "SOL-104,reclamo,2026-10-19,2026-11-20")})),
    Gap("G19", "La base de postulantes guarda hojas de vida de hace dos años", ["PRIV-04.a"],
        _set("privacy/inventory.json", lambda d: d["databases"][2].update(oldest_record="2024-11-02"))),
    Gap("G20", "Transferencia a un país sin nivel adecuado y sin excepción", ["PRIV-05.a"],
        _set("privacy/transfers.json", lambda d: d["transfers"].append(
            {"recipient": "Centro de contacto tercerizado", "country": "India", "data": "crm", "basis": None}))),
    Gap("G21", "El plan de respuesta a incidentes no se prueba hace más de un año", ["IR-01.a"],
        _set("ir/incidents.json", lambda d: d["plan"].update(last_tabletop="2025-09-10"))),
    Gap("G22", "Un incidente con datos personales se reportó a la SIC tarde", ["IR-01.b"],
        _set("ir/incidents.json", lambda d: d["incidents"][0].update(reported_to_sic_on="2026-09-02"))),
]


def build(gaps: list[Gap] | None = None) -> Snapshot:
    s = copy.deepcopy(build_good())
    for g in gaps or []:
        g.apply(s)
    return s


def write(snapshot: Snapshot, directory: Path | str) -> Path:
    d = Path(directory)
    for rel, content in snapshot.items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        text = content if isinstance(content, str) else json.dumps(content, ensure_ascii=False, indent=2) + "\n"
        p.write_text(text, encoding="utf-8", newline="\n")
    return d


def expected_failures(gaps: list[Gap]) -> set[str]:
    return {c for g in gaps for c in g.fails}
