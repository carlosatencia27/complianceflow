export type Status = "pass" | "fail" | "error" | "manual" | "excepcion" | "sin_control";
export type Count = Record<Status, number>;
export interface FwSummary { name: string; count: Count; pass_rate: number; total: number }
export interface RunRef { id: number; created_at: string; environment: string; as_of: string; totals: Count; pass_rate: number; pack_sha256: string | null; frameworks: Record<string, FwSummary> }
export interface Check { id: string; control: string; title: string; status: Status; summary: string; details: string[]; evidence: string[] }
export interface Control { id: string; title: string; status: Status; checks: string[]; maps: Record<string, string[]> }
export interface Requirement { id: string; title: string; controls: string[]; status: Status }
export interface Report {
  meta: { company: string; as_of: string }; generated_at: string; pack_sha256?: string; checks: Check[]; controls: Control[];
  frameworks: Record<string, { name: string; requirements: Requirement[]; count: Count }>; evidence: { path: string; sha256: string; bytes: number }[];
}
export interface Summary { latest: Record<string, RunRef>; history: Record<string, { id: number; created_at: string; pass_rate: number; fail: number }[]>; active_exceptions: number }
export interface Exc { id: number; environment: string; check_id: string; reason: string; approved_by: string; expires_on: string; revoked_by: string | null; active: boolean }

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await fetch(path, init);
  if (!r.ok) {
    let msg = `${r.status}`;
    try { const j = await r.json(); msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail); } catch { /* sin cuerpo */ }
    throw new Error(msg);
  }
  return r.json() as Promise<T>;
}
const post = <T,>(path: string, token: string, body?: unknown) => req<T>(path, {
  method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${token}` }, body: body ? JSON.stringify(body) : undefined,
});

export const api = {
  summary: () => req<Summary>("/api/summary"),
  run: (id: number) => req<RunRef & { report: Report }>(`/api/runs/${id}`),
  exceptions: () => req<Exc[]>("/api/exceptions"),
  accept: (token: string, body: { environment: string; check_id: string; reason: string; expires_on: string }) => post<Exc>("/api/exceptions", token, body),
  revoke: (token: string, id: number) => post<Exc>(`/api/exceptions/${id}/revoke`, token),
  manual: (token: string, body: { environment: string; control_id: string; document: string; sha256: string; date: string }) => post<{ id: number }>("/api/manual", token, body),
};
