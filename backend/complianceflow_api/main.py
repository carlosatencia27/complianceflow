"""API del panel de ComplianceFlow.

Secretos (variable o archivo NAME_FILE; nunca en el repositorio):
- COMPLIANCEFLOW_INGEST_TOKEN: para subir evaluaciones (laboratorio o CI).
- COMPLIANCEFLOW_ANALYSTS: "nombre=token,…". Aceptar un riesgo, revocarlo o registrar evidencia manual exige token de
  analista; la identidad sale del token y todo queda en la auditoría.
"""
from __future__ import annotations

import hmac
import re
from datetime import date, timedelta

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import PlainTextResponse, Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select

from complianceflow.engine import load_catalog
from complianceflow.report import to_html, to_markdown

from .db import Audit, ManualEvidence, RiskException, Run, aware, make_session_factory, now
from .secrets_io import bearer, pairs, secret

ENV = Field(pattern=r"^[a-z0-9-]{1,60}$")
MAX_EXCEPTION_DAYS = 180


class RunIn(BaseModel):
    environment: str = ENV
    report: dict


class ExceptionIn(BaseModel):
    environment: str = ENV
    check_id: str = Field(max_length=40)
    reason: str = Field(min_length=15, max_length=800)
    expires_on: date


class ManualIn(BaseModel):
    environment: str = ENV
    control_id: str = Field(max_length=40)
    document: str = Field(min_length=3, max_length=200)
    sha256: str
    date: date

    @field_validator("sha256")
    @classmethod
    def _hex(cls, v: str) -> str:
        if not re.fullmatch(r"[0-9a-f]{64}", v):
            raise ValueError("sha256 debe tener 64 caracteres hexadecimales en minúscula")
        return v


def create_app(database_url: str | None = None) -> FastAPI:
    Session = make_session_factory(database_url)
    catalog = load_catalog()
    check_ids = {k["id"] for c in catalog.controls for k in c.get("checks", [])}
    manual_controls = {c["id"] for c in catalog.controls if c.get("manual")}
    app = FastAPI(title="ComplianceFlow · panel", docs_url=None, redoc_url=None)

    def db():
        with Session() as s:
            yield s

    def ingest(authorization: str | None = Header(None)) -> None:
        expected = secret("COMPLIANCEFLOW_INGEST_TOKEN")
        if not expected or not hmac.compare_digest(bearer(authorization).encode(), expected.encode()):
            raise HTTPException(401, "token de ingesta inválido")

    def analyst(authorization: str | None = Header(None)) -> str:
        tok = bearer(authorization)
        for t, name in pairs(secret("COMPLIANCEFLOW_ANALYSTS")).items():
            if tok and hmac.compare_digest(tok.encode(), t.encode()):
                return name
        raise HTTPException(401, "token de analista inválido")

    def _run(r: Run, full: bool = False) -> dict:
        d = {"id": r.id, "created_at": aware(r.created_at).isoformat(), "environment": r.environment,
             "as_of": r.as_of.isoformat(), "totals": r.totals, "pass_rate": r.pass_rate, "pack_sha256": r.pack_sha256,
             "frameworks": {k: {"name": v["name"], "count": v["count"], "pass_rate": v["pass_rate"],
                                "total": len(v["requirements"])} for k, v in r.report["frameworks"].items()}}
        if full:
            d["report"] = r.report
        return d

    def _exc(e: RiskException) -> dict:
        return {"id": e.id, "environment": e.environment, "check_id": e.check_id, "reason": e.reason,
                "approved_by": e.approved_by, "created_at": aware(e.created_at).isoformat(),
                "expires_on": e.expires_on.isoformat(), "revoked_at": e.revoked_at and aware(e.revoked_at).isoformat(),
                "revoked_by": e.revoked_by, "active": e.revoked_at is None and e.expires_on >= date.today()}

    @app.get("/api/health")
    def health():
        return {"status": "ok"}

    @app.get("/api/catalog")
    def get_catalog():
        return {"frameworks": catalog.frameworks, "controls": catalog.controls}

    @app.post("/api/runs", status_code=201)
    def add_run(body: RunIn, _: None = Depends(ingest), s=Depends(db)):
        rep = body.report
        try:
            as_of = date.fromisoformat(rep["meta"]["as_of"])
            totals = rep["totals"]
            fw = rep["frameworks"]
            reqs = sum(len(f["requirements"]) for f in fw.values())
            rate = round(sum(f["count"]["pass"] for f in fw.values()) / reqs, 3) if reqs else 0.0
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            raise HTTPException(422, f"reporte con forma inesperada: {type(e).__name__}") from e
        r = Run(created_at=now(), environment=body.environment, as_of=as_of, totals=totals, pass_rate=rate,
                pack_sha256=rep.get("pack_sha256"), report=rep)
        s.add(r)
        s.add(Audit(ts=now(), actor="ingesta", action="subir_evaluacion",
                    detail={"environment": body.environment, "pack_sha256": rep.get("pack_sha256")}))
        s.commit()
        return {"id": r.id}

    @app.get("/api/summary")
    def summary(s=Depends(db)):
        latest, history = {}, {}
        for r in s.scalars(select(Run).order_by(Run.id.desc()).limit(500)):
            latest.setdefault(r.environment, _run(r))
            history.setdefault(r.environment, []).append({"id": r.id, "created_at": aware(r.created_at).isoformat(),
                                                          "pass_rate": r.pass_rate, "fail": r.totals.get("fail", 0)})
        active = [e for e in s.scalars(select(RiskException)) if e.revoked_at is None and e.expires_on >= date.today()]
        return {"latest": latest, "history": {k: list(reversed(v[:20])) for k, v in history.items()},
                "active_exceptions": len(active)}

    @app.get("/api/runs")
    def runs(environment: str | None = Query(None, max_length=60), s=Depends(db)):
        q = select(Run).order_by(Run.id.desc()).limit(100)
        if environment:
            q = q.where(Run.environment == environment)
        return [_run(r) for r in s.scalars(q)]

    def _get_run(rid: int, s) -> Run:
        r = s.get(Run, rid)
        if not r:
            raise HTTPException(404, "no existe")
        return r

    @app.get("/api/runs/{rid}")
    def run(rid: int, s=Depends(db)):
        return _run(_get_run(rid, s), full=True)

    @app.get("/api/runs/{rid}/report.md")
    def run_md(rid: int, s=Depends(db)):
        r = _get_run(rid, s)
        return PlainTextResponse(to_markdown(r.report), media_type="text/markdown; charset=utf-8",
                                 headers={"content-disposition": f'attachment; filename="cumplimiento-{r.environment}-{r.id}.md"'})

    @app.get("/api/runs/{rid}/report.html")
    def run_html(rid: int, s=Depends(db)):
        r = _get_run(rid, s)
        return Response(to_html(r.report), media_type="text/html; charset=utf-8",
                        headers={"content-disposition": f'attachment; filename="cumplimiento-{r.environment}-{r.id}.html"'})

    @app.get("/api/state")
    def state(environment: str = Query(..., max_length=60), s=Depends(db)):
        """Lo que la siguiente evaluación debe tener en cuenta: riesgos aceptados vigentes y evidencia manual."""
        exc = {e.check_id: {"approved_by": e.approved_by, "expires_on": e.expires_on.isoformat(), "reason": e.reason}
               for e in s.scalars(select(RiskException).where(RiskException.environment == environment))
               if e.revoked_at is None and e.expires_on >= date.today()}
        manual = {}
        for m in s.scalars(select(ManualEvidence).where(ManualEvidence.environment == environment).order_by(ManualEvidence.id)):
            manual[m.control_id] = {"document": m.document, "date": m.date.isoformat(), "sha256": m.sha256,
                                    "registered_by": m.registered_by}
        return {"exceptions": exc, "manual": manual}

    @app.get("/api/exceptions")
    def exceptions(s=Depends(db)):
        return [_exc(e) for e in s.scalars(select(RiskException).order_by(RiskException.id.desc()))]

    @app.post("/api/exceptions", status_code=201)
    def add_exception(body: ExceptionIn, who: str = Depends(analyst), s=Depends(db)):
        if body.check_id not in check_ids:
            raise HTTPException(422, f"verificación desconocida: {body.check_id}")
        today = date.today()
        if not today < body.expires_on <= today + timedelta(days=MAX_EXCEPTION_DAYS):
            raise HTTPException(422, f"el vencimiento debe estar entre mañana y {MAX_EXCEPTION_DAYS} días")
        dup = s.scalars(select(RiskException).where(RiskException.environment == body.environment,
                                                     RiskException.check_id == body.check_id,
                                                     RiskException.revoked_at.is_(None))).all()
        if any(e.expires_on >= today for e in dup):
            raise HTTPException(409, "ya hay un riesgo aceptado vigente para esa verificación")
        e = RiskException(environment=body.environment, check_id=body.check_id, reason=body.reason, approved_by=who,
                          created_at=now(), expires_on=body.expires_on)
        s.add(e)
        s.add(Audit(ts=now(), actor=who, action="aceptar_riesgo",
                    detail={"environment": body.environment, "check_id": body.check_id, "expires_on": body.expires_on.isoformat(),
                            "reason": body.reason}))
        s.commit()
        return _exc(e)

    @app.post("/api/exceptions/{eid}/revoke")
    def revoke(eid: int, who: str = Depends(analyst), s=Depends(db)):
        e = s.get(RiskException, eid)
        if not e:
            raise HTTPException(404, "no existe")
        if e.revoked_at:
            raise HTTPException(409, f"ya fue revocado por {e.revoked_by}")
        e.revoked_at, e.revoked_by = now(), who
        s.add(Audit(ts=now(), actor=who, action="revocar_riesgo", detail={"exception": eid, "check_id": e.check_id}))
        s.commit()
        return _exc(e)

    @app.post("/api/manual", status_code=201)
    def add_manual(body: ManualIn, who: str = Depends(analyst), s=Depends(db)):
        if body.control_id not in manual_controls:
            raise HTTPException(422, f"{body.control_id} no admite evidencia manual")
        if body.date > date.today():
            raise HTTPException(422, "la fecha del documento no puede ser futura")
        m = ManualEvidence(environment=body.environment, control_id=body.control_id, document=body.document,
                           sha256=body.sha256, date=body.date, registered_by=who, created_at=now())
        s.add(m)
        s.add(Audit(ts=now(), actor=who, action="registrar_evidencia",
                    detail={"environment": body.environment, "control_id": body.control_id, "document": body.document,
                            "sha256": body.sha256}))
        s.commit()
        return {"id": m.id}

    @app.get("/api/audit")
    def audit(s=Depends(db)):
        return [{"id": a.id, "ts": aware(a.ts).isoformat(), "actor": a.actor, "action": a.action, "detail": a.detail}
                for a in s.scalars(select(Audit).order_by(Audit.id.desc()).limit(200))]

    return app
