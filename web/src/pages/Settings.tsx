import { useState } from "react";
import { api, useAuth, useApi } from "../api";
import { Can } from "../App";
import { Since } from "../components/bits";

interface Action {
  id: string; kind: string; summary: string;
  params: { name: string; type: string; description: string }[];
}
interface Provider {
  id: string; label: string; vendor: string; model: string; role: string;
  enabled: boolean; api_key_last4: string;
  last_ok_at: string | null; last_error: string | null;
}
interface Providers { implemented: boolean; providers: Provider[] }

const VENDORS = [
  { id: "anthropic",         label: "Anthropic",        model: "claude-haiku-4-5-20251001" },
  { id: "openai_compatible", label: "OpenAI-compatible", model: "deepseek-chat" },
  { id: "google",            label: "Google",           model: "gemini-2.5-flash" },
];

function ProviderCard() {
  const { data, reload } = useApi<Providers>("/llm-providers");
  const [adding, setAdding] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [form, setForm] = useState({
    label: "", vendor: "anthropic", model: VENDORS[0].model,
    api_key: "", base_url: "", role: "standard",
    input_cost_per_mtok: "", output_cost_per_mtok: "",
  });

  async function save() {
    setBusy("save"); setMsg(null);
    try {
      await api("/llm-providers", {
        method: "POST",
        body: JSON.stringify({
          label: form.label || `${form.vendor} (${form.role})`,
          vendor: form.vendor,
          model: form.model,
          api_key: form.api_key,
          base_url: form.base_url || null,
          role: form.role,
          input_cost_per_mtok: form.input_cost_per_mtok
            ? Number(form.input_cost_per_mtok) : null,
          output_cost_per_mtok: form.output_cost_per_mtok
            ? Number(form.output_cost_per_mtok) : null,
        }),
      });
      setAdding(false);
      setForm({ ...form, api_key: "", label: "" });
      reload();
    } catch (e: any) {
      setMsg({ ok: false, text: typeof e?.body?.detail === "string" ? e.body.detail : "Failed to save." });
    } finally { setBusy(null); }
  }

  async function test(id: string) {
    setBusy(id); setMsg(null);
    try {
      const r: any = await api(`/llm-providers/${id}/test`, { method: "POST" });
      setMsg({ ok: !!r.ok, text: r.ok ? `Reachable (${r.latency_ms ?? "?"}ms)` : (r.error || "Failed") });
      reload();
    } catch (e: any) {
      setMsg({ ok: false, text: typeof e?.body?.detail === "string" ? e.body.detail : "Test failed." });
    } finally { setBusy(null); }
  }

  async function remove(id: string) {
    setBusy(id);
    try { await api(`/llm-providers/${id}`, { method: "DELETE" }); reload(); }
    finally { setBusy(null); }
  }

  return (
    <div className="card" style={{ marginBottom: 18 }}>
      <div className="row" style={{ marginBottom: 10 }}>
        <div className="label">LLM providers</div>
        <span className="spacer" />
        {!adding && <button onClick={() => setAdding(true)}>Add provider</button>}
      </div>

      {msg && (
        <div className={`notice ${msg.ok ? "" : "bad"}`} style={{ marginBottom: 12 }}>
          {msg.text}
        </div>
      )}

      {data?.providers?.length ? (
        <div className="table-wrap" style={{ marginBottom: 14 }}>
          <table>
            <thead>
              <tr><th>Label</th><th>Vendor</th><th>Model</th><th>Role</th><th>Key</th><th>Status</th><th></th></tr>
            </thead>
            <tbody>
              {data.providers.map((p) => (
                <tr key={p.id}>
                  <td>{p.label}</td>
                  <td className="dim">{p.vendor}</td>
                  <td className="mono faint" style={{ fontSize: 11 }}>{p.model}</td>
                  <td><span className="pill neutral">{p.role}</span></td>
                  <td className="mono faint">••••{p.api_key_last4}</td>
                  <td>
                    {p.last_error
                      ? <span className="pill bad" title={p.last_error}>error</span>
                      : p.last_ok_at ? <span className="pill ok">ok</span>
                      : <span className="pill neutral">untested</span>}
                  </td>
                  <td className="right nowrap">
                    <button onClick={() => test(p.id)} disabled={busy === p.id}>Test</button>{" "}
                    <button onClick={() => remove(p.id)} disabled={busy === p.id}>Remove</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="dim" style={{ fontSize: 13 }}>
          No provider configured. Incidents will be scored by rules but never analysed.
        </p>
      )}

      {adding && (
        <div style={{ borderTop: "1px solid var(--border)", paddingTop: 14 }}>
          <div className="filters">
            <div>
              <label>Vendor</label>
              <select
                value={form.vendor}
                onChange={(e) => {
                  const v = VENDORS.find((x) => x.id === e.target.value)!;
                  setForm({ ...form, vendor: v.id, model: v.model });
                }}
              >
                {VENDORS.map((v) => <option key={v.id} value={v.id}>{v.label}</option>)}
              </select>
            </div>
            <div>
              <label>Model</label>
              <input value={form.model} onChange={(e) => setForm({ ...form, model: e.target.value })} />
            </div>
            <div>
              <label>Role</label>
              <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
                <option value="standard">standard</option>
                <option value="escalation">escalation (high/critical)</option>
              </select>
            </div>
          </div>
          <div className="field">
            <label>API key</label>
            <input
              type="password"
              value={form.api_key}
              placeholder="sk-..."
              onChange={(e) => setForm({ ...form, api_key: e.target.value })}
            />
          </div>
          {form.vendor === "openai_compatible" && (
            <div className="field">
              <label>Base URL</label>
              <input
                value={form.base_url}
                placeholder="https://api.deepseek.com/v1"
                onChange={(e) => setForm({ ...form, base_url: e.target.value })}
              />
            </div>
          )}
          {/* Optional. Left blank, spend is reported as unknown rather than
              as zero — a console quietly showing $0.00 for a paid API is
              worse than one admitting it does not know the rate. */}
          <div className="filters">
            <div>
              <label>Input $ / M tokens (optional)</label>
              <input
                inputMode="decimal"
                placeholder="e.g. 0.80"
                value={form.input_cost_per_mtok}
                onChange={(e) =>
                  setForm({ ...form, input_cost_per_mtok: e.target.value })}
              />
            </div>
            <div>
              <label>Output $ / M tokens (optional)</label>
              <input
                inputMode="decimal"
                placeholder="e.g. 4.00"
                value={form.output_cost_per_mtok}
                onChange={(e) =>
                  setForm({ ...form, output_cost_per_mtok: e.target.value })}
              />
            </div>
          </div>
          <div className="row">
            <button className="primary" onClick={save} disabled={busy === "save" || form.api_key.length < 8}>
              {busy === "save" ? "Saving…" : "Save"}
            </button>
            <button onClick={() => setAdding(false)}>Cancel</button>
          </div>
        </div>
      )}

      <p className="faint" style={{ fontSize: 12, marginTop: 12, marginBottom: 0 }}>
        Keys are encrypted with AES-GCM using a key held outside the database, so
        a database dump alone cannot read them. They are never returned to this
        page; only the last four characters are shown.
      </p>
    </div>
  );
}
interface UsageModel {
  model: string; ok: number; failed: number;
  input_tokens: number; output_tokens: number; attempts: number;
  estimated_cost: number | null;
}
interface Usage {
  implemented: boolean; days: number; models: UsageModel[];
  failures: { kind: string; count: number }[];
  estimated_cost: number | null; cost_note: string | null;
}

/**
 * What the analyzer has spent, and how it has been failing.
 *
 * The failure breakdown is the useful half. "Analysis failed 40 times" is not
 * actionable; "38 of them were rate_limit" says to slow the worker down or
 * configure a second provider, and "12 were auth" says the key is wrong.
 */
function UsageCard() {
  const { data } = useApi<Usage>("/analysis/usage?days=30");
  if (!data) return null;

  const models = data.models ?? [];
  const total = models.reduce(
    (a, m) => a + m.input_tokens + m.output_tokens, 0);

  return (
    <div className="card mt">
      <div className="label" style={{ marginBottom: 12 }}>
        Analyzer usage — last {data.days} days
      </div>

      {!models.length ? (
        <p className="dim" style={{ fontSize: 13, margin: 0 }}>
          No analyses have run yet. Incidents are still scored by rules;
          analysis only adds interpretation.
        </p>
      ) : (
        <>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Model</th>
                  <th className="right">OK</th>
                  <th className="right">Failed</th>
                  <th className="right">Tokens in</th>
                  <th className="right">Tokens out</th>
                  <th className="right">Cost</th>
                </tr>
              </thead>
              <tbody>
                {models.map((m) => (
                  <tr key={m.model}>
                    <td className="mono">{m.model}</td>
                    <td className="right">{m.ok}</td>
                    <td className="right" style={{ color: m.failed ? "var(--bad)" : undefined }}>
                      {m.failed || "—"}
                    </td>
                    <td className="right mono">{m.input_tokens.toLocaleString()}</td>
                    <td className="right mono">{m.output_tokens.toLocaleString()}</td>
                    <td className="right mono">
                      {m.estimated_cost === null
                        ? <span className="faint">unknown</span>
                        : `$${m.estimated_cost.toFixed(2)}`}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="row" style={{ marginTop: 10, flexWrap: "wrap" }}>
            <span className="pill neutral">{total.toLocaleString()} tokens</span>
            {data.estimated_cost !== null && (
              <span className="pill info">
                ≈ ${data.estimated_cost.toFixed(2)} estimated
              </span>
            )}
            {data.failures?.map((f) => (
              <span key={f.kind} className="pill warn">
                {f.kind.replace(/_/g, " ")} ×{f.count}
              </span>
            ))}
          </div>

          {data.cost_note && (
            <p className="faint" style={{ fontSize: 12, marginTop: 10, marginBottom: 0 }}>
              {data.cost_note} Add the vendor's per-million-token rates when
              configuring a provider to see spend here.
            </p>
          )}
        </>
      )}
    </div>
  );
}

interface AuditRow {
  id: number; occurred_at: string; actor_type: string; action: string;
  target_type: string | null; target_id: string | null; ip: string | null;
}

export function Settings() {
  const { me } = useAuth();
  const { data: actions } = useApi<Action[]>("/actions");
  const { data: providers } = useApi<Providers>(
    me?.role === "superadmin" ? "/llm-providers" : null
  );
  const { data: audit } = useApi<AuditRow[]>(
    me?.role === "superadmin" ? "/audit?limit=25" : null
  );

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Settings</h2>
          <p>Account, action library, providers and audit.</p>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 18 }}>
        <div className="label" style={{ marginBottom: 10 }}>Account</div>
        <div className="row" style={{ flexWrap: "wrap", gap: 20 }}>
          <div>
            <div className="faint" style={{ fontSize: 11 }}>EMAIL</div>
            <div>{me?.email}</div>
          </div>
          <div>
            <div className="faint" style={{ fontSize: 11 }}>ROLE</div>
            <span className={`pill ${me?.role === "superadmin" ? "info" : "neutral"}`}>
              {me?.role}
            </span>
          </div>
          <div>
            <div className="faint" style={{ fontSize: 11 }}>MFA</div>
            <span className={`pill ${me?.totp_enabled ? "ok" : "bad"}`}>
              {me?.totp_enabled ? "enabled" : "OFF"}
            </span>
          </div>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 18 }}>
        <div className="row" style={{ marginBottom: 10 }}>
          <div className="label">Users</div>
          <span className="spacer" />
          <Can resource="users" verb="create" label="Invite user" />
        </div>
        <p className="dim" style={{ fontSize: 13, margin: 0 }}>
          Superadmins invite by one-time link; the invitee sets their own password
          and enrols MFA. New accounts start read-only. Creating users and granting
          permissions are superadmin-only and cannot be delegated, because an
          account that can grant permissions can grant itself anything.
        </p>
      </div>

      <ProviderCard />

      {me?.role === "superadmin" && <UsageCard />}

      <div className="card" style={{ marginBottom: 18 }}>
        <div className="label" style={{ marginBottom: 10 }}>
          Action library ({actions?.length ?? 0})
        </div>
        <p className="dim" style={{ fontSize: 13, marginTop: 0 }}>
          The complete set of things this system can do to a monitored server. It
          lives in code, not in a table, and the agent carries its own copy and
          re-validates. No action accepts a command string.
        </p>
        <div className="table-wrap" style={{ marginTop: 12 }}>
          <table>
            <thead>
              <tr><th>Action</th><th>Kind</th><th>Does</th><th>Parameters</th></tr>
            </thead>
            <tbody>
              {actions?.map((a) => (
                <tr key={a.id}>
                  <td className="mono">{a.id}</td>
                  <td>
                    <span className={`pill ${a.kind === "destructive" ? "bad" : "neutral"}`}>
                      {a.kind}
                    </span>
                  </td>
                  <td className="dim">{a.summary}</td>
                  <td className="mono faint" style={{ fontSize: 11 }}>
                    {a.params.map((p) => `${p.name}:${p.type}`).join(", ") || "none"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="faint" style={{ fontSize: 12, marginTop: 10, marginBottom: 0 }}>
          Destructive actions require a human with MFA and the specific grant for
          that server. Enforced by database trigger, not by this UI.
        </p>
      </div>

      {me?.role === "superadmin" && (
        <div className="card">
          <div className="label" style={{ marginBottom: 10 }}>Audit log (latest 25)</div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>When</th><th>Actor</th><th>Action</th><th>Target</th><th>IP</th></tr>
              </thead>
              <tbody>
                {audit?.map((a) => (
                  <tr key={a.id}>
                    <td className="dim"><Since iso={a.occurred_at} /></td>
                    <td className="dim">{a.actor_type}</td>
                    <td className="mono">{a.action}</td>
                    <td className="faint mono" style={{ fontSize: 11 }}>
                      {a.target_id ? `${a.target_type}/${a.target_id.slice(0, 8)}` : "–"}
                    </td>
                    <td className="faint mono" style={{ fontSize: 11 }}>{a.ip || "–"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="faint" style={{ fontSize: 12, marginTop: 10, marginBottom: 0 }}>
            Append-only and hash-chained. Postgres refuses UPDATE and DELETE on this
            table.
          </p>
        </div>
      )}
    </>
  );
}
