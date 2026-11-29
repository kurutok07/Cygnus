import { useState } from "react";
import { api, useApi, useAuth, useLive } from "../api";

interface Analysis {
  id: string;
  model: string;
  prompt_version: string;
  created_at: string;
  error: string | null;
  verdict: string | null;
  confidence: number | null;
  malware_family: string | null;
  summary: string | null;
  reasoning: string | null;
  // Plain strings per ANALYSIS_SCHEMA. Typed loosely because a provider
  // without forced tool use can return objects regardless of the schema.
  indicators: any[];
  likely_persistence: string[];
  recommended_actions: { action_id: string; params: Record<string, any>; rationale: string }[];
  needs_human_review: boolean;
  suggested_disposition: string | null;
  // Set instead of the above when the model suggested something that would
  // CLOSE the alert on a host we already believe may be attacker-controlled.
  // The suggestion is still shown; the button that acts on it is not.
  suggested_disposition_withheld: string | null;
  disposition_reason: string | null;
  kb_matches: { id: string; name: string; score: number }[];
  tokens: [number | null, number | null];
  latency_ms: number | null;
}

/**
 * Indicators, rendered for what the schema actually produces.
 *
 * ANALYSIS_SCHEMA declares `indicators` as an array of plain strings —
 * "concrete observables: paths, process names, ports". This component used to
 * read `.indicator` and `.significance` off each item, which are both
 * undefined on a string, so a real analysis rendered one empty table row per
 * indicator. Invisible until a model actually returned some.
 *
 * Objects are still tolerated. The Anthropic path forces the schema through
 * tool use, but the OpenAI-compatible path only asks for it in the prompt, so
 * a provider can and will hand back a shape nobody asked for. Rendering
 * nothing is the one response that leaves the operator with no idea an
 * indicator existed.
 */
function Indicators({ items }: { items: any[] }) {
  const rows = items.map((raw) =>
    typeof raw === "string"
      ? { text: raw, note: "" }
      : {
          text: String(raw?.indicator ?? raw?.value ?? raw?.ioc ?? ""),
          note: String(raw?.significance ?? raw?.note ?? ""),
        }
  );

  // Anything we could not make sense of is shown as JSON rather than dropped.
  const salvaged = rows.map((r, n) =>
    r.text || r.note ? r : { text: JSON.stringify(items[n]), note: "" }
  );

  // Plain strings are a list, not a two-column table with an empty column.
  if (salvaged.every((r) => !r.note)) {
    return (
      <ul className="mono" style={{ fontSize: 12.5, marginTop: 0 }}>
        {salvaged.map((r, n) => <li key={n}>{r.text}</li>)}
      </ul>
    );
  }

  return (
    <table>
      <tbody>
        {salvaged.map((r, n) => (
          <tr key={n}>
            <td className="mono" style={{ width: 240 }}>{r.text}</td>
            <td className="dim">{r.note}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function VerdictPill({ verdict }: { verdict: string | null }) {
  if (!verdict) return null;
  const cls =
    verdict === "malicious" ? "bad"
    : verdict === "suspicious" ? "warn"
    : verdict === "benign" ? "ok"
    : "neutral";
  return <span className={`pill ${cls}`}>{verdict.replace(/_/g, " ")}</span>;
}

const DISP_LABEL: Record<string, string> = {
  examined: "Examined",
  benign: "Benign",
  false_positive: "False positive",
  unsure: "Unsure",
};

/**
 * What the model thinks you should FILE this as.
 *
 * It fills the form. It does not submit it. Every other route from model
 * output to a state change in this system goes through a person — actions
 * need MFA, severity is the rules' alone — and closing an alert is a state
 * change like any other. "Use this" pre-selects the disposition and pastes
 * the model's sentence into the note; a human still reads it and presses
 * Save, and can change either first.
 *
 * `unsure` is deliberately not offerable. It is the honest answer more often
 * than the other three and it has no button, because there is nothing to
 * apply — which also stops it reading as a fourth thing you could file.
 */
function DispositionSuggestion({
  a,
  onUse,
}: {
  a: Analysis;
  onUse?: (status: string, note: string) => void;
}) {
  const withheld = a.suggested_disposition_withheld;
  const d = a.suggested_disposition || withheld;
  if (!d) return null;

  const label = DISP_LABEL[d] || d;
  const cls =
    d === "examined" ? "bad" : d === "unsure" ? "neutral" : "ok";

  return (
    <div className="card" style={{ marginBottom: 14, padding: "12px 14px" }}>
      <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
        <div className="label">Suggested disposition</div>
        <span className={`pill ${cls}`}>{label}</span>
        <span className="spacer" />
        {onUse && !withheld && d !== "unsure" && (
          <button onClick={() => onUse(d, a.disposition_reason || "")}>
            Use this
          </button>
        )}
      </div>

      {a.disposition_reason && (
        <p className="dim" style={{ fontSize: 13, margin: "8px 0 0" }}>
          {a.disposition_reason}
        </p>
      )}

      {withheld ? (
        <div className="notice bad" style={{ marginTop: 10, marginBottom: 0 }}>
          <strong>Not offered as a one-click action on this host</strong>
          <div className="dim" style={{ marginTop: 4, fontSize: 12.5 }}>
            This server is untrusted, and the model read text an attacker with
            root on it may have written. "{label}" would close the alert, so
            the suggestion is shown but the button is not. Decide it yourself
            from evidence you trust.
          </div>
        </div>
      ) : (
        <div className="faint" style={{ fontSize: 11.5, marginTop: 8 }}>
          A suggestion. It fills the disposition form; it does not submit it.
        </div>
      )}
    </div>
  );
}

export function AnalysisPanel({
  incidentId,
  onUseDisposition,
}: {
  incidentId: string;
  onUseDisposition?: (status: string, note: string) => void;
}) {
  const { me } = useAuth();
  // The bug this fixes: the worker completes an analysis every 60 seconds and
  // this panel had no way to know. It showed "no model has looked at this"
  // over a finished analysis until someone reloaded the page.
  const live = useLive();
  const { data, loading, reload } = useApi<{ analysis: Analysis | null }>(
    `/incidents/${incidentId}/analysis`, [live.analyses_at]
  );
  const [running, setRunning] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  async function run() {
    setRunning(true);
    setErr(null);
    try {
      await api(`/incidents/${incidentId}/analyse?force=true`, { method: "POST" });
      reload();
    } catch (e: any) {
      setErr(
        typeof e?.body?.detail === "string" ? e.body.detail : "Analysis failed."
      );
    } finally {
      setRunning(false);
    }
  }

  if (loading) return <div className="card mt"><p className="dim">Loading analysis…</p></div>;

  const a = data?.analysis;

  if (!a) {
    return (
      <div className="card mt">
        <div className="row" style={{ marginBottom: 8 }}>
          <div className="label">Analysis</div>
          <span className="spacer" />
          <button className="primary" onClick={run} disabled={running}>
            {running ? "Analysing…" : "Analyse"}
          </button>
        </div>
        <p className="dim" style={{ fontSize: 13, margin: 0 }}>
          No model has looked at this incident. Rules scored it; analysis adds
          interpretation, family identification and what to check next.
        </p>
        {err && <div className="notice bad" style={{ marginTop: 12 }}>{err}</div>}
      </div>
    );
  }

  if (a.error) {
    return (
      <div className="card mt">
        <div className="row" style={{ marginBottom: 8 }}>
          <div className="label">Analysis</div>
          <span className="spacer" />
          <button onClick={run} disabled={running}>Retry</button>
        </div>
        <div className="notice bad" style={{ margin: 0 }}>
          <strong>Analysis failed</strong>
          <div className="dim mono" style={{ marginTop: 4, fontSize: 12 }}>{a.error}</div>
        </div>
      </div>
    );
  }

  return (
    <div className="card mt">
      <div className="row" style={{ marginBottom: 12, flexWrap: "wrap" }}>
        <div className="label">Analysis</div>
        <VerdictPill verdict={a.verdict} />
        {a.confidence !== null && (
          <span className="pill neutral">
            confidence {Math.round(a.confidence * 100)}%
          </span>
        )}
        {a.malware_family && <span className="pill info">{a.malware_family}</span>}
        {a.needs_human_review && (
          <span className="pill warn">needs human review</span>
        )}
        <span className="spacer" />
        <button onClick={run} disabled={running}>
          {running ? "Re-analysing…" : "Re-run"}
        </button>
      </div>

      {/* The model interprets; it never sets severity. That stays with the
          rules, so a hijacked analyzer changes the prose and nothing else. */}
      <div className="notice" style={{ marginBottom: 14 }}>
        <div className="dim" style={{ fontSize: 12 }}>
          This is model output. It did not set the severity and cannot lower the
          rule score. Treat it as a second opinion, not a verdict.
        </div>
      </div>

      <DispositionSuggestion a={a} onUse={onUseDisposition} />

      {a.summary && (
        <p style={{ marginTop: 0, fontSize: 14 }}>{a.summary}</p>
      )}

      {a.reasoning && (
        <>
          <div className="label" style={{ marginTop: 16, marginBottom: 6 }}>Reasoning</div>
          <p className="dim" style={{ margin: 0, fontSize: 13, whiteSpace: "pre-wrap" }}>
            {a.reasoning}
          </p>
        </>
      )}

      {a.indicators?.length > 0 && (
        <>
          <div className="label" style={{ marginTop: 18, marginBottom: 8 }}>Indicators</div>
          <Indicators items={a.indicators} />
        </>
      )}

      {a.likely_persistence?.length > 0 && (
        <>
          <div className="label" style={{ marginTop: 18, marginBottom: 8 }}>
            Check for these too
          </div>
          <ul className="dim" style={{ fontSize: 13, marginTop: 0 }}>
            {a.likely_persistence.map((p, n) => <li key={n}>{p}</li>)}
          </ul>
        </>
      )}

      {a.recommended_actions?.length > 0 && (
        <>
          <div className="label" style={{ marginTop: 18, marginBottom: 8 }}>
            Suggested investigation
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Action</th><th>Parameters</th><th>Why</th></tr>
              </thead>
              <tbody>
                {a.recommended_actions.map((act, n) => (
                  <tr key={n}>
                    <td className="mono">{act.action_id}</td>
                    <td className="mono faint" style={{ fontSize: 11 }}>
                      {JSON.stringify(act.params)}
                    </td>
                    <td className="dim">{act.rationale}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="faint" style={{ fontSize: 12, marginTop: 8, marginBottom: 0 }}>
            Read-only actions only. The model cannot propose anything
            destructive, and nothing here runs without a human approving it.
            Execution arrives in P6.
          </p>
        </>
      )}

      <div className="row faint" style={{ fontSize: 11, marginTop: 18, flexWrap: "wrap" }}>
        <span>{a.model}</span>
        <span>prompt {a.prompt_version}</span>
        {a.tokens[0] && <span>{a.tokens[0]} in / {a.tokens[1]} out</span>}
        {a.latency_ms && <span>{a.latency_ms}ms</span>}
        {a.kb_matches?.length > 0 && (
          <span>kb: {a.kb_matches.map((k) => k.name).join(", ")}</span>
        )}
        {me?.role === "superadmin" && (
          <a
            href={`/api/v1/analyses/${a.id}/request`}
            target="_blank"
            rel="noreferrer"
          >
            view exactly what was sent
          </a>
        )}
      </div>
    </div>
  );
}
