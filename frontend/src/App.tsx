import { useCallback, useEffect, useState } from "react";
import { api, type Exc, type Report, type RunRef, type Status, type Summary } from "./api";

const LABEL: Record<Status, string> = { pass: "cumple", fail: "no cumple", error: "sin evidencia", manual: "manual pendiente", excepcion: "riesgo aceptado", sin_control: "sin control" };
const ENVS: Record<string, string> = { bien: "Ambiente al día", "con-brechas": "Ambiente con brechas" };
const pct = (n: number) => `${Math.round(n * 100)} %`;
const time = (iso: string) => new Date(iso).toLocaleString("es-CO", { dateStyle: "short", timeStyle: "short" });
const plusDays = (n: number) => new Date(Date.now() + n * 864e5).toISOString().slice(0, 10);

function Pill({ s }: { s: Status }) { return <span className={`st st-${s}`}>{LABEL[s]}</span>; }

export default function App() {
  const [sum, setSum] = useState<Summary | null>(null);
  const [env, setEnv] = useState("con-brechas");
  const [run, setRun] = useState<(RunRef & { report: Report }) | null>(null);
  const [excs, setExcs] = useState<Exc[]>([]);
  const [token, setToken] = useState("");
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");

  const load = useCallback(async () => {
    try {
      const [s, e] = await Promise.all([api.summary(), api.exceptions()]);
      setSum(s); setExcs(e); setErr("");
    } catch (e) { setErr((e as Error).message); }
  }, []);
  useEffect(() => { load(); const t = setInterval(load, 15000); return () => clearInterval(t); }, [load]);
  const latestId = sum?.latest[env]?.id;
  useEffect(() => { if (latestId) api.run(latestId).then(setRun).catch((e) => setErr((e as Error).message)); else setRun(null); }, [latestId]);

  async function act(f: () => Promise<unknown>, ok: string) {
    try { await f(); setMsg(ok); setErr(""); load(); } catch (e) { setErr((e as Error).message); setMsg(""); }
  }
  function accept(checkId: string) {
    const reason = window.prompt(`¿Por qué se acepta el riesgo de ${checkId}? (control compensatorio, plan, fecha)`);
    if (!reason) return;
    const days = Number(window.prompt("¿Por cuántos días? (máximo 180)", "60") ?? "0");
    if (!days) return;
    act(() => api.accept(token, { environment: env, check_id: checkId, reason, expires_on: plusDays(days) }), `Riesgo aceptado para ${checkId}: se aplica en la próxima evaluación.`);
  }

  if (!sum) return <div className="page"><p className="muted">{err ? `No se pudo cargar: ${err}` : "Cargando…"}</p></div>;
  const rep = run?.report;
  const byId = Object.fromEntries((rep?.checks ?? []).map((c) => [c.id, c]));
  const hist = sum.history[env] ?? [];
  const activeFor = (id: string) => excs.find((e) => e.active && e.environment === env && e.check_id === id);

  return (
    <div className="page">
      <header className="row between">
        <div>
          <h1>ComplianceFlow</h1>
          <p className="muted">Cumplimiento como código de <b>Acme Andina</b> · ISO 27001, NIST CSF 2.0 y Ley 1581 · evidencia sintética del laboratorio</p>
        </div>
        <div className="row">
          <label className="login">Ambiente
            <select value={env} onChange={(e) => setEnv(e.target.value)}>
              {Object.keys({ ...ENVS, ...sum.latest }).map((k) => <option key={k} value={k}>{ENVS[k] ?? k}</option>)}
            </select></label>
          <label className="login">Token de analista
            <input type="password" value={token} onChange={(e) => setToken(e.target.value)} placeholder="para aceptar riesgos" autoComplete="off" /></label>
        </div>
      </header>
      {err && <p className="err">{err}</p>}
      {msg && <p className="muted">{msg}</p>}

      {!run || !rep ? <p className="muted">Aún no hay evaluaciones de este ambiente: <code>docker compose run --rm lab</code></p> : (<>
        <section className="tiles">
          <div className="tile"><span>Verificaciones que no cumplen</span><b>{run.totals.fail + run.totals.error}</b><small>de {rep.checks.length} (incluye evidencia manual)</small></div>
          <div className="tile"><span>Requisitos que cumplen</span><b>{pct(run.pass_rate)}</b><small>sumando los tres marcos</small></div>
          <div className="tile"><span>Riesgos aceptados vigentes</span><b>{sum.active_exceptions}</b><small>con responsable y vencimiento</small></div>
          <div className="tile"><span>Fecha de corte</span><b>{run.as_of}</b><small>evaluado {time(run.created_at)}</small></div>
        </section>

        <section className="fw">{Object.entries(rep.frameworks).map(([k, f]) => {
          const n = f.requirements.length, c = f.count;
          return (
            <div className="card" key={k}>
              <h3>{f.name}</h3>
              <div className="stack" title={`${c.pass} cumplen, ${c.fail + c.error} no cumplen, ${c.manual + c.excepcion} manual o aceptados`}>
                {c.pass > 0 && <div className="s-pass" style={{ flex: c.pass }} />}
                {c.fail + c.error > 0 && <div className="s-fail" style={{ flex: c.fail + c.error }} />}
                {c.manual + c.excepcion + c.sin_control > 0 && <div className="s-other" style={{ flex: c.manual + c.excepcion + c.sin_control }} />}
              </div>
              <p className="small"><b>{c.pass}</b> de {n} requisitos cumplen · <b>{c.fail + c.error}</b> no cumplen{c.manual ? ` · ${c.manual} con evidencia manual pendiente` : ""}{c.excepcion ? ` · ${c.excepcion} con riesgo aceptado` : ""}</p>
              <table><tbody>{f.requirements.filter((q) => q.status !== "pass").map((q) => (
                <tr key={q.id}><td className="nowrap"><code>{q.id}</code></td><td className="small">{q.title}<div className="muted">{q.controls.join(", ")}</div></td><td><Pill s={q.status} /></td></tr>
              ))}</tbody></table>
            </div>
          );
        })}</section>

        <section className="card">
          <div className="row between">
            <h2>Controles y evidencia automática</h2>
            <span className="small"><a href={`/api/runs/${run.id}/report.md`}>Reporte .md</a> · <a href={`/api/runs/${run.id}/report.html`}>Reporte .html</a></span>
          </div>
          <div className="tbl-scroll"><table>
            <thead><tr><th>Control</th><th>Verificación</th><th>Estado</th><th>Resultado</th><th></th></tr></thead>
            <tbody>{rep.controls.flatMap((c) => c.checks.map((kid, i) => {
              const k = byId[kid];
              if (!k) return null;
              const ex = activeFor(k.id);
              return (
                <tr key={kid}>
                  <td className="nowrap">{i === 0 ? <><b>{c.id}</b><div className="muted small">{c.title}</div></> : null}</td>
                  <td className="small">{k.title}<div className="muted"><code>{k.evidence.join(", ") || "documento"}</code></div></td>
                  <td><Pill s={k.status} /></td>
                  <td className="small">{k.summary}{k.details.slice(0, 4).map((d) => <div key={d} className="muted">{d}</div>)}</td>
                  <td>{k.status === "fail" && !ex && <button className="ghost" disabled={!token} title={token ? "" : "Escribe tu token de analista"} onClick={() => accept(k.id)}>Aceptar riesgo</button>}
                    {ex && <span className="muted small">aceptado por {ex.approved_by} hasta {ex.expires_on}</span>}
                    {k.status === "manual" && <button className="ghost" disabled={!token} onClick={() => {
                      const doc = window.prompt("Nombre del documento (p. ej. certificados-2026.pdf)"); if (!doc) return;
                      const sha = window.prompt("SHA-256 del documento (64 caracteres)"); if (!sha) return;
                      act(() => api.manual(token, { environment: env, control_id: k.control, document: doc, sha256: sha.trim().toLowerCase(), date: plusDays(0) }), "Evidencia registrada: se aplica en la próxima evaluación.");
                    }}>Registrar documento</button>}</td>
                </tr>
              );
            }))}</tbody>
          </table></div>
        </section>

        <section className="two">
          <div className="card">
            <h2>Paquete de evidencia</h2>
            <p className="small">Huella del manifiesto (SHA-256): <code>{run.pack_sha256}</code></p>
            <div className="tbl-scroll"><table>
              <thead><tr><th>Archivo</th><th>SHA-256</th></tr></thead>
              <tbody>{rep.evidence.map((e) => <tr key={e.path}><td className="nowrap"><code>{e.path}</code></td><td className="small"><code>{e.sha256.slice(0, 16)}…</code></td></tr>)}</tbody>
            </table></div>
            <p className="muted small">Comprobar que nadie la cambió: <code>complianceflow verify carpeta-del-reporte</code></p>
          </div>
          <div className="card">
            <h2>Riesgos aceptados</h2>
            {excs.length === 0 ? <p className="muted">Ninguno.</p> : (
              <table><thead><tr><th>Verificación</th><th>Motivo</th><th>Estado</th></tr></thead>
                <tbody>{excs.map((e) => (
                  <tr key={e.id}><td className="nowrap"><code>{e.check_id}</code><div className="muted small">{ENVS[e.environment] ?? e.environment}</div></td>
                    <td className="small">{e.reason}<div className="muted">aceptado por {e.approved_by} · vence {e.expires_on}</div></td>
                    <td>{e.active ? <button className="ghost" disabled={!token} onClick={() => act(() => api.revoke(token, e.id), "Riesgo revocado.")}>Revocar</button>
                      : <span className="muted small">{e.revoked_by ? `revocado por ${e.revoked_by}` : "vencido"}</span>}</td></tr>
                ))}</tbody></table>
            )}
            <h3>Historial de este ambiente</h3>
            {hist.length === 0 ? <p className="muted">Sin evaluaciones.</p> : (
              <table><thead><tr><th>Evaluación</th><th className="num">Requisitos que cumplen</th><th className="num">Fallas</th></tr></thead>
                <tbody>{hist.slice(-8).reverse().map((h) => <tr key={h.id}><td>{time(h.created_at)}</td><td className="num">{pct(h.pass_rate)}</td><td className="num">{h.fail}</td></tr>)}</tbody></table>
            )}
          </div>
        </section>
      </>)}
      <p className="muted small">La correspondencia entre marcos y controles es una guía hecha para este laboratorio; no es asesoría legal ni una certificación.</p>
    </div>
  );
}
