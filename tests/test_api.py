from datetime import date, timedelta

import pytest
from starlette.testclient import TestClient

from complianceflow import lab
from complianceflow.engine import evaluate
from complianceflow_api.main import create_app

ING = "ingesta-" + "x" * 30
TOK = {"camila": "c" * 24, "laura": "l" * 24}


@pytest.fixture
def c(tmp_path, monkeypatch):
    monkeypatch.setenv("COMPLIANCEFLOW_INGEST_TOKEN", ING)
    monkeypatch.setenv("COMPLIANCEFLOW_ANALYSTS", ",".join(f"{k}={v}" for k, v in TOK.items()))
    return TestClient(create_app(f"sqlite:///{tmp_path / 'a.db'}"))


def h(tok):
    return {"authorization": f"Bearer {tok}"}


def report(tmp_path, gaps=()):
    return evaluate(lab.write(lab.build(list(gaps)), tmp_path / f"ev{len(gaps)}"))


def test_runs_need_ingest_token_and_show_in_summary(c, tmp_path):
    body = {"environment": "con-brechas", "report": report(tmp_path, lab.GAPS)}
    assert c.post("/api/runs", json=body).status_code == 401
    assert c.post("/api/runs", json=body, headers=h("mala")).status_code == 401
    rid = c.post("/api/runs", json=body, headers=h(ING)).json()["id"]
    assert c.post("/api/runs", json={"environment": "bien", "report": report(tmp_path)}, headers=h(ING)).status_code == 201
    s = c.get("/api/summary").json()
    assert s["latest"]["con-brechas"]["totals"]["fail"] == 22 and s["latest"]["bien"]["pass_rate"] > 0.9
    assert s["latest"]["con-brechas"]["frameworks"]["ley1581"]["count"]["fail"] == 10
    md = c.get(f"/api/runs/{rid}/report.md")
    assert md.status_code == 200 and "attachment" in md.headers["content-disposition"] and "PRIV-01" in md.text
    assert c.post("/api/runs", json={"environment": "x", "report": {"meta": {}}}, headers=h(ING)).status_code == 422
    assert c.post("/api/runs", json={"environment": "../x", "report": {}}, headers=h(ING)).status_code == 422


def test_risk_exceptions_are_limited_audited_and_feed_the_next_run(c):
    soon = (date.today() + timedelta(days=60)).isoformat()
    body = {"environment": "con-brechas", "check_id": "LOG-01.a", "expires_on": soon,
            "reason": "El firewall nuevo llega en febrero; se compensa con revisión semanal"}
    assert c.post("/api/exceptions", json=body).status_code == 401
    assert c.post("/api/exceptions", json={**body, "check_id": "NO-EXISTE"}, headers=h(TOK["camila"])).status_code == 422
    far = (date.today() + timedelta(days=400)).isoformat()
    assert c.post("/api/exceptions", json={**body, "expires_on": far}, headers=h(TOK["camila"])).status_code == 422
    e = c.post("/api/exceptions", json=body, headers=h(TOK["camila"])).json()
    assert e["approved_by"] == "camila" and e["active"]
    assert c.post("/api/exceptions", json=body, headers=h(TOK["laura"])).status_code == 409
    assert c.get("/api/state", params={"environment": "con-brechas"}).json()["exceptions"]["LOG-01.a"]["approved_by"] == "camila"
    assert c.get("/api/state", params={"environment": "bien"}).json()["exceptions"] == {}
    assert c.post(f"/api/exceptions/{e['id']}/revoke", headers=h(TOK["laura"])).json()["revoked_by"] == "laura"
    assert c.post(f"/api/exceptions/{e['id']}/revoke", headers=h(TOK["laura"])).status_code == 409
    assert c.get("/api/state", params={"environment": "con-brechas"}).json()["exceptions"] == {}
    actions = [a["action"] for a in c.get("/api/audit").json()]
    assert actions[:2] == ["revocar_riesgo", "aceptar_riesgo"]


def test_manual_evidence(c):
    body = {"environment": "bien", "control_id": "AWR-01", "document": "certificados-2026.pdf", "sha256": "a" * 64,
            "date": date.today().isoformat()}
    assert c.post("/api/manual", json=body).status_code == 401
    assert c.post("/api/manual", json={**body, "control_id": "IAM-01"}, headers=h(TOK["laura"])).status_code == 422
    assert c.post("/api/manual", json={**body, "sha256": "xyz"}, headers=h(TOK["laura"])).status_code == 422
    future = (date.today() + timedelta(days=3)).isoformat()
    assert c.post("/api/manual", json={**body, "date": future}, headers=h(TOK["laura"])).status_code == 422
    assert c.post("/api/manual", json=body, headers=h(TOK["laura"])).status_code == 201
    assert c.get("/api/state", params={"environment": "bien"}).json()["manual"]["AWR-01"]["document"] == "certificados-2026.pdf"
