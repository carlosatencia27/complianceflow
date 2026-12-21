"""Recolectores en vivo: actualizan archivos de evidencia consultando sistemas reales antes de evaluar.

Por ahora: las cabeceras HTTP de la tienda (WEB-01). Los demás archivos del laboratorio vienen de exportaciones
(proveedor de identidad, nube, copias, Trivy…), que en una empresa real llegarían por sus APIs.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import httpx

KEEP = ("strict-transport-security", "content-security-policy", "x-content-type-options", "server", "x-frame-options",
        "referrer-policy")


def http_headers(url: str, evidence_dir: Path | str, public_url: str | None = None, timeout: float = 10) -> dict:
    r = httpx.get(url, timeout=timeout, follow_redirects=False)
    data = {"url": public_url or url, "fetched_from": url, "status": r.status_code,
            "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "headers": {k: v for k, v in r.headers.items() if k.lower() in KEEP}}
    p = Path(evidence_dir) / "web" / "headers.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    return data
