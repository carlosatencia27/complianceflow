"""Verificaciones automáticas sobre evidencia técnica. Cada una recibe la evidencia ya leída y devuelve
(estado, resumen, detalles). Estados: pass, fail. Si la evidencia falta o no tiene la forma esperada, el motor marca
`error` (nunca `pass`): sin evidencia no se puede afirmar que algo cumple.
"""
from __future__ import annotations

import csv
import io
from datetime import date, datetime, timedelta, timezone
from typing import Callable

Result = tuple[str, str, list[str]]


class Ctx:
    def __init__(self, as_of: date, holidays: set[date], adequate: set[str], read: Callable[[str], object]):
        self.as_of, self.holidays, self.adequate, self.read = as_of, holidays, adequate, read
        self.instant = datetime(as_of.year, as_of.month, as_of.day, 12, tzinfo=timezone.utc)

    def days_since(self, d: str) -> int:
        return (self.as_of - date.fromisoformat(d[:10])).days

    def business_days(self, start: date, end: date) -> int:
        """Días hábiles después de `start` hasta `end` inclusive (sin sábados, domingos ni festivos)."""
        n, d = 0, start
        while d < end:
            d += timedelta(days=1)
            if d.weekday() < 5 and d not in self.holidays:
                n += 1
        return n


def _verdict(bad: list[str], ok_msg: str, bad_msg: str) -> Result:
    return ("fail", bad_msg.format(n=len(bad)), bad) if bad else ("pass", ok_msg, [])


def mfa_admins(data, p, ctx) -> Result:
    admins = [u for u in data["users"] if u["admin"] and u["status"] == "active"]
    bad = [u["user"] for u in admins if not u["mfa"]]
    return _verdict(bad, f"{len(admins)} administradores activos, todos con MFA", "{n} administradores sin MFA")


def mfa_all(data, p, ctx) -> Result:
    active = [u for u in data["users"] if u["status"] == "active"]
    bad = [u["user"] for u in active if not u["mfa"]]
    return _verdict(bad, f"{len(active)} cuentas activas, todas con MFA", "{n} cuentas activas sin MFA")


def no_departed_active(data, p, ctx) -> Result:
    bad = [f"{u['user']} (salió el {u['departed_on']})" for u in data["users"] if u["departed_on"] and u["status"] == "active"]
    return _verdict(bad, "Ningún exempleado con cuenta activa", "{n} exempleados con cuenta activa")


def inactive_disabled(data, p, ctx) -> Result:
    bad = [f"{u['user']} ({ctx.days_since(u['last_login'])} días sin ingresar)" for u in data["users"]
           if u["status"] == "active" and ctx.days_since(u["last_login"]) > p["days"]]
    return _verdict(bad, f"Ninguna cuenta activa lleva más de {p['days']} días sin uso",
                    "{n} cuentas activas sin uso por más de " + str(p["days"]) + " días")


def access_review_recent(data, p, ctx) -> Result:
    age = ctx.days_since(data["last_review"])
    admins = {u["user"] for u in ctx.read("iam/users.json")["users"] if u["admin"] and u["status"] == "active"}
    missing = sorted(admins - set(data["reviewed_admins"]))
    bad = ([f"última revisión hace {age} días ({data['last_review']})"] if age > p["days"] else []) + \
          [f"{a} no aparece en la revisión" for a in missing]
    return _verdict(bad, f"Revisión del {data['last_review']} ({age} días), cubre a los {len(admins)} administradores",
                    "La revisión de accesos no está al día")


def buckets_encrypted(data, p, ctx) -> Result:
    bad = [b["name"] for b in data["buckets"] if not b["encrypted"]]
    return _verdict(bad, f"{len(data['buckets'])} buckets cifrados", "{n} buckets sin cifrar")


def no_public_personal_data(data, p, ctx) -> Result:
    bad = [b["name"] for b in data["buckets"] if b["public"] and b["personal_data"]]
    return _verdict(bad, "Ningún bucket con datos personales es público", "{n} buckets con datos personales públicos")


def db_tls(data, p, ctx) -> Result:
    bad = []
    for i in data["instances"]:
        if i["ssl"] != "on" or not i["hostssl_only"]:
            bad.append(f"{i['name']}: acepta conexiones sin TLS")
        if i.get("ssl_min_protocol_version") not in ("TLSv1.2", "TLSv1.3"):
            bad.append(f"{i['name']}: permite TLS anterior a 1.2")
        if i["password_encryption"] != "scram-sha-256":
            bad.append(f"{i['name']}: contraseñas con {i['password_encryption']}")
    return _verdict(bad, f"{len(data['instances'])} bases exigen TLS ≥ 1.2 y SCRAM", "{n} problemas de cifrado en tránsito")


def http_headers(data, p, ctx) -> Result:
    h = {k.lower(): v for k, v in data["headers"].items()}
    bad = []
    hsts = h.get("strict-transport-security", "")
    if "max-age=" not in hsts or int(hsts.split("max-age=")[1].split(";")[0].strip() or 0) < 15552000:
        bad.append("falta HSTS de al menos 180 días")
    if "content-security-policy" not in h:
        bad.append("falta Content-Security-Policy")
    if h.get("x-content-type-options", "").lower() != "nosniff":
        bad.append("falta X-Content-Type-Options: nosniff")
    if any(ch.isdigit() for ch in h.get("server", "")):
        bad.append(f"el servidor anuncia su versión ({h['server']})")
    return _verdict(bad, f"{data['url']} responde con HSTS, CSP y nosniff", "{n} problemas en las cabeceras de la tienda")


def backup_recent(data, p, ctx) -> Result:
    bad = []
    for d in data["databases"]:
        hours = (ctx.instant - datetime.fromisoformat(d["last_success"].replace("Z", "+00:00"))).total_seconds() / 3600
        if hours > p["hours"]:
            bad.append(f"{d['name']}: última copia exitosa hace {hours:.0f} horas")
    return _verdict(bad, f"{len(data['databases'])} bases con copia de las últimas {p['hours']} horas", "{n} bases sin copia reciente")


def restore_tested(data, p, ctx) -> Result:
    bad = [f"{d['name']}: última prueba {d['last_restore_test']}" + ("" if d["restore_ok"] else " (falló)")
           for d in data["databases"] if ctx.days_since(d["last_restore_test"]) > p["days"] or not d["restore_ok"]]
    return _verdict(bad, f"Restauración probada en los últimos {p['days']} días", "{n} bases sin prueba de restauración reciente")


def no_overdue_vulns(data, p, ctx) -> Result:
    bad, pending = [], 0
    for r in data.get("Results") or []:
        for v in r.get("Vulnerabilities") or []:
            limit = p.get(v["Severity"])
            if limit is None:
                continue
            if not v.get("FixedVersion"):
                pending += 1
                continue
            age = ctx.days_since(v["PublishedDate"])
            if age > limit:
                bad.append(f"{v['VulnerabilityID']} {v['Severity']} en {v['PkgName']}: {age} días, arreglo {v['FixedVersion']}")
    note = f" ({pending} sin arreglo disponible, en seguimiento)" if pending else ""
    return _verdict(bad, "Sin vulnerabilidades vencidas" + note, "{n} vulnerabilidades vencidas" + note)


def log_retention(data, p, ctx) -> Result:
    bad = [f"{s['system']}: " + ("no envía logs" if not s["forwarding"] else f"conserva {s['retention_days']} días")
           for s in data["sources"] if not s["forwarding"] or s["retention_days"] < p["days"]]
    return _verdict(bad, f"{len(data['sources'])} sistemas envían logs y los conservan ≥ {p['days']} días", "{n} sistemas incumplen")


def branch_protection(data, p, ctx) -> Result:
    bad = [r["name"] for r in data["repos"] if not r["protected"] or r["required_reviews"] < 1 or r["allow_force_push"]]
    return _verdict(bad, f"{len(data['repos'])} repositorios protegidos con revisión", "{n} repositorios sin protección")


def ci_security_scan(data, p, ctx) -> Result:
    bad = [r["name"] for r in data["repos"] if not r["ci_security_scan"]]
    return _verdict(bad, "Todos los repositorios escanean en CI", "{n} repositorios sin escaneo")


def rnbd_registered(data, p, ctx) -> Result:
    bad = []
    for d in data["databases"]:
        if not d["personal_data"]:
            continue
        if not d["rnbd_registered"]:
            bad.append(f"{d['name']}: no está inscrita")
        elif not d["rnbd_updated_on"] or date.fromisoformat(d["rnbd_updated_on"]).year != ctx.as_of.year:
            bad.append(f"{d['name']}: sin actualizar en {ctx.as_of.year}")
    n = sum(d["personal_data"] for d in data["databases"])
    return _verdict(bad, f"{n} bases con datos personales inscritas y actualizadas", "{n} bases con problemas en el RNBD")


def _rows(text: str) -> list[dict]:
    return list(csv.DictReader(io.StringIO(text)))


def consent_for_all(data, p, ctx) -> Result:
    customers = {r["customer_id"] for r in _rows(data)}
    consents = {r["customer_id"]: r for r in _rows(ctx.read(p["consents"]))}
    bad = sorted(c for c in customers if c not in consents or not all(
        consents[c].get(k) for k in ("authorized_on", "channel", "purposes")))
    return _verdict(bad, f"{len(customers)} clientes con autorización registrada", "{n} clientes sin autorización completa")


def requests_on_time(data, p, ctx) -> Result:
    bad, n = [], 0
    for r in _rows(data):
        n += 1
        limit = p[r["type"]]
        start = date.fromisoformat(r["received_on"])
        end = date.fromisoformat(r["answered_on"]) if r["answered_on"] else ctx.as_of
        used = ctx.business_days(start, end)
        if used > limit:
            state = "respondida" if r["answered_on"] else "SIN responder"
            bad.append(f"{r['request_id']} ({r['type']}): {state} en {used} días hábiles (máximo {limit})")
    return _verdict(bad, f"{n} solicitudes atendidas en plazo", "{n} solicitudes fuera de plazo")


def retention_respected(data, p, ctx) -> Result:
    bad = [f"{d['name']}: dato más antiguo de {d['oldest_record']} ({ctx.days_since(d['oldest_record'])} días, máximo "
           f"{d['retention_days']})" for d in data["databases"]
           if d["personal_data"] and d["retention_days"] and ctx.days_since(d["oldest_record"]) > d["retention_days"]]
    return _verdict(bad, "Ninguna base supera su plazo de conservación", "{n} bases guardan datos de más")


def transfers_allowed(data, p, ctx) -> Result:
    bad = [f"{t['recipient']} → {t['country']}" for t in data["transfers"]
           if t["country"] not in ctx.adequate and not t.get("basis")]
    return _verdict(bad, f"{len(data['transfers'])} transferencias a países con nivel adecuado o con excepción",
                    "{n} transferencias sin base legal")


def ir_plan_tested(data, p, ctx) -> Result:
    age = ctx.days_since(data["plan"]["last_tabletop"])
    bad = [f"último simulacro hace {age} días ({data['plan']['last_tabletop']})"] if age > p["days"] else []
    return _verdict(bad, f"Simulacro del plan {data['plan']['version']} hace {age} días", "El plan no se ha probado este año")


def breaches_reported(data, p, ctx) -> Result:
    bad = []
    for i in data["incidents"]:
        if not i["personal_data"]:
            continue
        start = date.fromisoformat(i["detected_on"])
        end = date.fromisoformat(i["reported_to_sic_on"]) if i["reported_to_sic_on"] else ctx.as_of
        used = ctx.business_days(start, end)
        if used > p["business_days"]:
            bad.append(f"{i['id']}: " + (f"reportado en {used} días hábiles" if i["reported_to_sic_on"]
                                         else f"sin reportar tras {used} días hábiles"))
    n = sum(i["personal_data"] for i in data["incidents"])
    return _verdict(bad, f"{n} incidentes con datos personales reportados en plazo", "{n} incidentes reportados tarde")


CHECKS: dict[str, Callable] = {f.__name__: f for f in (
    mfa_admins, mfa_all, no_departed_active, inactive_disabled, access_review_recent, buckets_encrypted,
    no_public_personal_data, db_tls, http_headers, backup_recent, restore_tested, no_overdue_vulns, log_retention,
    branch_protection, ci_security_scan, rnbd_registered, consent_for_all, requests_on_time, retention_respected,
    transfers_allowed, ir_plan_tested, breaches_reported)}
