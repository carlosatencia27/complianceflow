"""Reporte para auditoría: JSON, Markdown, HTML autocontenido y paquete de evidencia con huellas SHA-256.

El paquete copia cada archivo de evidencia usado y escribe manifest.json con su huella; el reporte incluye la huella
del manifiesto. Así un auditor puede comprobar después que la evidencia no cambió.
"""
from __future__ import annotations

import hashlib
import html
import json
import shutil
from pathlib import Path

LABEL = {"pass": "cumple", "fail": "no cumple", "error": "sin evidencia válida", "manual": "evidencia manual pendiente",
         "excepcion": "riesgo aceptado", "sin_control": "sin control asignado"}
ICON = {"pass": "✔", "fail": "✘", "error": "!", "manual": "…", "excepcion": "≈", "sin_control": "–"}


def to_markdown(r: dict) -> str:
    m = r["meta"]
    out = [f"# Reporte de cumplimiento — {m['company']}", "",
           f"Fecha de corte de la evidencia: **{m['as_of']}** · generado {r['generated_at']}",
           f"Huella del paquete de evidencia (SHA-256 del manifiesto): `{r.get('pack_sha256', 'sin paquete')}`", "",
           "> Correspondencia entre marcos y controles hecha para este laboratorio. No es asesoría legal ni una certificación.", "",
           "## Resumen por marco", "", "| Marco | Requisitos | Cumple | No cumple | Sin evidencia | Manual | Riesgo aceptado |",
           "|---|---|---|---|---|---|---|"]
    for f in r["frameworks"].values():
        c = f["count"]
        out.append(f"| {f['name']} | {len(f['requirements'])} | {c['pass']} | {c['fail']} | {c['error']} | {c['manual']} | {c['excepcion']} |")
    out += ["", "## Controles", "", "| Control | Estado | Verificación | Resultado |", "|---|---|---|---|"]
    by_id = {k["id"]: k for k in r["checks"]}
    for c in r["controls"]:
        for kid in c["checks"]:
            k = by_id[kid]
            det = "; ".join(k["details"][:5]).replace("|", "/")
            out.append(f"| {c['id']} {c['title']} | {ICON[c['status']]} {LABEL[c['status']]} | {k['title']} | "
                       f"{ICON[k['status']]} {k['summary']}{(' — ' + det) if det else ''} |")
    for f in r["frameworks"].values():
        out += ["", f"## {f['name']}", "", "| Requisito | Estado | Controles |", "|---|---|---|"]
        for q in f["requirements"]:
            out.append(f"| {q['id']} {q['title']} | {ICON[q['status']]} {LABEL[q['status']]} | {', '.join(q['controls']) or '—'} |")
    out += ["", "## Evidencia", "", "| Archivo | SHA-256 | Bytes |", "|---|---|---|"]
    out += [f"| `{e['path']}` | `{e['sha256']}` | {e['bytes']} |" for e in r["evidence"]]
    return "\n".join(out) + "\n"


CSS = ("body{font:14px system-ui,sans-serif;margin:32px;color:#1b1b1b}table{border-collapse:collapse;width:100%;margin:8px 0 24px}"
       "th,td{border-bottom:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}th{background:#f4f4f4}"
       ".fail{color:#a4161a;font-weight:600}.error{color:#8a4b00;font-weight:600}.pass{color:#1d5c2e}.small{color:#555;font-size:12px}"
       "code{font-size:12px}")


def to_html(r: dict) -> str:
    e = html.escape
    m = r["meta"]
    rows = []
    by_id = {k["id"]: k for k in r["checks"]}
    for c in r["controls"]:
        for kid in c["checks"]:
            k = by_id[kid]
            det = "".join(f"<div class='small'>{e(d)}</div>" for d in k["details"][:8])
            rows.append(f"<tr><td>{e(c['id'])} {e(c['title'])}</td><td class='{k['status']}'>{e(LABEL[k['status']])}</td>"
                        f"<td>{e(k['title'])}</td><td>{e(k['summary'])}{det}</td></tr>")
    fw = "".join(f"<tr><td>{e(f['name'])}</td><td>{len(f['requirements'])}</td><td>{f['count']['pass']}</td>"
                 f"<td class='fail'>{f['count']['fail']}</td><td>{f['count']['error']}</td><td>{f['count']['manual']}</td></tr>"
                 for f in r["frameworks"].values())
    ev = "".join(f"<tr><td><code>{e(x['path'])}</code></td><td><code>{e(x['sha256'])}</code></td></tr>" for x in r["evidence"])
    return (f"<!doctype html><html lang='es'><head><meta charset='utf-8'><title>Cumplimiento — {e(m['company'])}</title>"
            f"<style>{CSS}</style></head><body><h1>Reporte de cumplimiento — {e(m['company'])}</h1>"
            f"<p>Fecha de corte: <b>{e(m['as_of'])}</b> · generado {e(r['generated_at'])}<br>"
            f"Huella del paquete de evidencia: <code>{e(str(r.get('pack_sha256', 'sin paquete')))}</code></p>"
            "<p class='small'>Correspondencia hecha para este laboratorio. No es asesoría legal ni una certificación.</p>"
            "<h2>Resumen por marco</h2><table><tr><th>Marco</th><th>Requisitos</th><th>Cumple</th><th>No cumple</th>"
            f"<th>Sin evidencia</th><th>Manual</th></tr>{fw}</table><h2>Controles</h2><table><tr><th>Control</th><th>Estado</th>"
            f"<th>Verificación</th><th>Resultado</th></tr>{''.join(rows)}</table><h2>Evidencia</h2><table><tr><th>Archivo</th>"
            f"<th>SHA-256</th></tr>{ev}</table></body></html>")


def write_pack(report: dict, evidence_dir: Path | str, out: Path | str) -> dict:
    src, out = Path(evidence_dir), Path(out)
    ev_out = out / "evidence"
    if ev_out.exists():
        shutil.rmtree(ev_out)
    for e in report["evidence"] + [{"path": "meta.json"}]:
        dst = ev_out / e["path"]
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src / e["path"], dst)
    manifest = {"as_of": report["meta"]["as_of"], "files": report["evidence"]}
    mtext = json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    (ev_out / "manifest.json").write_text(mtext, encoding="utf-8", newline="\n")
    report["pack_sha256"] = hashlib.sha256(mtext.encode()).hexdigest()
    (out / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8", newline="\n")
    (out / "report.md").write_text(to_markdown(report), encoding="utf-8", newline="\n")
    (out / "report.html").write_text(to_html(report), encoding="utf-8", newline="\n")
    return report


def verify_pack(out: Path | str) -> list[str]:
    """Vuelve a calcular las huellas del paquete; devuelve la lista de archivos que no coinciden."""
    out = Path(out)
    manifest = json.loads((out / "evidence" / "manifest.json").read_text(encoding="utf-8"))
    bad = []
    for f in manifest["files"]:
        p = out / "evidence" / f["path"]
        if not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest() != f["sha256"]:
            bad.append(f["path"])
    return bad
