import json
import shutil

import pytest

from complianceflow import lab
from complianceflow.engine import CatalogError, evaluate, failing, load_catalog
from complianceflow.report import verify_pack, write_pack


@pytest.fixture
def good(tmp_path):
    return lab.write(lab.build(), tmp_path / "bien")


def test_good_environment_passes_everything(good):
    r = evaluate(good)
    assert failing(r) == set() and r["totals"]["pass"] == 22
    assert all(f["count"]["fail"] == 0 for f in r["frameworks"].values())


def test_all_gaps_fail_exactly_what_was_seeded(tmp_path):
    r = evaluate(lab.write(lab.build(lab.GAPS), tmp_path / "x"))
    assert failing(r) == lab.expected_failures(lab.GAPS)


@pytest.mark.parametrize("gap", lab.GAPS, ids=lambda g: g.id)
def test_each_gap_alone_fails_only_its_checks(tmp_path, gap):
    assert failing(evaluate(lab.write(lab.build([gap]), tmp_path / gap.id))) == set(gap.fails)


def test_missing_or_malformed_evidence_is_an_error_not_a_pass(good):
    (good / "cloud/storage.json").unlink()
    (good / "sdlc/repos.json").write_text(json.dumps({"repositorios": []}), encoding="utf-8")
    st = {c["id"]: c["status"] for c in evaluate(good)["checks"]}
    assert st["DAT-01.a"] == st["DAT-01.b"] == st["DEV-01.a"] == st["DEV-01.b"] == "error"


def test_framework_status_follows_the_worst_control(tmp_path):
    g = next(x for x in lab.GAPS if x.id == "G16")  # base sin inscribir en el RNBD
    r = evaluate(lab.write(lab.build([g]), tmp_path / "x"))
    ley = {q["id"]: q["status"] for q in r["frameworks"]["ley1581"]["requirements"]}
    assert ley["L1581.Art25"] == "fail" and ley["L1581.Art9"] == "pass"
    iso = {q["id"]: q["status"] for q in r["frameworks"]["iso27001"]["requirements"]}
    assert iso["A.5.34"] == "fail" and iso["A.6.3"] == "manual"


def test_exceptions_and_manual_evidence(good, tmp_path):
    bad = lab.write(lab.build([lab.GAPS[12]]), tmp_path / "x")  # G13: logs del firewall solo 30 días
    r = evaluate(bad, exceptions={"LOG-01.a": {"approved_by": "camila", "expires_on": "2027-03-01"}},
                 manual={"AWR-01": {"document": "certificados-2026.pdf", "date": "2026-11-30"}})
    st = {c["id"]: c["status"] for c in r["checks"]}
    assert st["LOG-01.a"] == "excepcion" and st["AWR-01.manual"] == "pass" and failing(r) == set()
    old = evaluate(good, manual={"AWR-01": {"document": "certificados-2024.pdf", "date": "2024-11-30"}})
    assert {c["id"]: c["status"] for c in old["checks"]}["AWR-01.manual"] == "manual"  # vencida


def test_business_days_skip_weekends_and_colombian_holidays(tmp_path):
    from datetime import date
    from complianceflow.checks import Ctx
    cat = load_catalog()
    ctx = Ctx(date(2026, 12, 15), cat.holidays, cat.adequate, lambda p: None)
    assert ctx.business_days(date(2026, 8, 3), date(2026, 8, 12)) == 6       # 7 de agosto es festivo
    assert ctx.business_days(date(2026, 10, 9), date(2026, 10, 13)) == 1     # viernes → martes; el lunes 12 es festivo


def test_evidence_pack_detects_tampering(good, tmp_path):
    out = tmp_path / "out"
    rep = write_pack(evaluate(good), good, out)
    assert len(rep["pack_sha256"]) == 64 and verify_pack(out) == []
    assert (out / "report.html").read_text(encoding="utf-8").startswith("<!doctype html>")
    p = out / "evidence" / "iam" / "users.json"
    p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
    assert verify_pack(out) == ["iam/users.json"]


def test_evidence_paths_cannot_escape_the_folder(good, tmp_path):
    shutil.copytree(load_catalog.__globals__["HOME"] / "catalog", tmp_path / "cat")
    ctl = tmp_path / "cat" / "controls.yml"
    ctl.write_text(ctl.read_text(encoding="utf-8").replace("source: cloud/storage.json", "source: ../../secreto.json"),
                   encoding="utf-8")
    r = evaluate(good, load_catalog(tmp_path / "cat"))
    assert {c["id"]: c["status"] for c in r["checks"]}["DAT-01.a"] == "error"


def test_catalog_validation_rejects_unknown_requirements(tmp_path):
    shutil.copytree(load_catalog.__globals__["HOME"] / "catalog", tmp_path / "cat")
    ctl = tmp_path / "cat" / "controls.yml"
    ctl.write_text(ctl.read_text(encoding="utf-8").replace("[A.8.2, A.8.5]", "[A.8.2, A.9.99]"), encoding="utf-8")
    with pytest.raises(CatalogError):
        load_catalog(tmp_path / "cat")
