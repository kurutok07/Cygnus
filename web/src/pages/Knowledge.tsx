import { useState } from "react";
import { api, useApi } from "../api";
import { ErrorBox, Loading } from "../components/bits";
import { Can, useToast } from "../App";

interface Entry {
  id: string; slug: string; name: string; family: string | null;
  summary: string; components: any[]; detection_signature: any;
  relationships: string | null; recommended_response: any[];
  confidence: string; source: string; first_seen: string | null;
  origin_incident_id: string | null; updated_at: string | null;
}

interface Draft {
  slug: string; name: string; family: string | null; summary: string;
  components: any[]; detection_signature: any; relationships: string;
  recommended_response: string[]; confidence: string;
  origin_incident_id: string | null;
}

const BLANK: Draft = {
  slug: "", name: "", family: "", summary: "", components: [],
  detection_signature: { triage_signals: [] }, relationships: "",
  recommended_response: [], confidence: "suspected", origin_incident_id: null,
};

/**
 * Create or edit an entry.
 *
 * The detection signature is edited as raw JSON on purpose. `triage_signals`
 * is the field retrieval actually matches on, it is a small closed vocabulary
 * of rule codes, and a form that hid it behind checkboxes would go stale every
 * time a rule is added. Anyone writing knowledge-base entries knows what a
 * signal code is.
 */
function Editor({
  initial,
  entryId,
  onDone,
  onCancel,
}: {
  initial: Draft;
  entryId?: string;
  onDone: () => void;
  onCancel: () => void;
}) {
  const [d, setD] = useState<Draft>(initial);
  const [sig, setSig] = useState(JSON.stringify(initial.detection_signature, null, 2));
  const [steps, setSteps] = useState((initial.recommended_response || []).join("\n"));
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const toast = useToast();

  async function save() {
    setBusy(true);
    setErr(null);
    let signature: any;
    try {
      signature = JSON.parse(sig || "{}");
    } catch {
      setErr("The detection signature is not valid JSON.");
      setBusy(false);
      return;
    }

    const body: any = {
      name: d.name,
      summary: d.summary,
      family: d.family || null,
      components: d.components || [],
      detection_signature: signature,
      relationships: d.relationships || null,
      recommended_response: steps.split("\n").map((s) => s.trim()).filter(Boolean),
      confidence: d.confidence,
    };
    if (!entryId) {
      body.slug = d.slug;
      if (d.origin_incident_id) body.origin_incident_id = d.origin_incident_id;
    }

    try {
      await api(entryId ? `/knowledge/${entryId}` : "/knowledge", {
        method: entryId ? "PATCH" : "POST",
        body: JSON.stringify(body),
      });
      toast({ kind: "info", title: entryId ? "Entry updated" : "Entry created" });
      onDone();
    } catch (e: any) {
      const detail = e?.body?.detail;
      setErr(
        typeof detail === "object" ? detail.message
        : typeof detail === "string" ? detail
        : "Could not save this entry."
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card" style={{ marginBottom: 16 }}>
      <div className="label" style={{ marginBottom: 12 }}>
        {entryId ? "Edit entry" : "New entry"}
      </div>

      {err && <div className="notice bad" style={{ marginBottom: 12 }}>{err}</div>}

      {!entryId && (
        <div className="field">
          <label>Slug</label>
          <input
            value={d.slug}
            placeholder="zsvc-cryptominer-v1"
            onChange={(e) => setD({ ...d, slug: e.target.value })}
          />
          <span className="faint" style={{ fontSize: 11 }}>
            Lowercase, hyphens, no spaces. Permanent — it is how this entry is
            referred to elsewhere.
          </span>
        </div>
      )}

      <div className="field">
        <label>Name</label>
        <input value={d.name} onChange={(e) => setD({ ...d, name: e.target.value })} />
      </div>

      <div className="field">
        <label>Family</label>
        <input
          value={d.family || ""}
          placeholder="generic-linux-miner"
          onChange={(e) => setD({ ...d, family: e.target.value })}
        />
      </div>

      <div className="field">
        <label>Summary</label>
        <textarea
          rows={5}
          value={d.summary}
          onChange={(e) => setD({ ...d, summary: e.target.value })}
        />
      </div>

      <div className="field">
        <label>Relationships</label>
        <textarea
          rows={3}
          placeholder="What else this tends to arrive with, and what people miss when cleaning up."
          value={d.relationships}
          onChange={(e) => setD({ ...d, relationships: e.target.value })}
        />
      </div>

      <div className="field">
        <label>Recommended response — one step per line</label>
        <textarea rows={5} value={steps} onChange={(e) => setSteps(e.target.value)} />
      </div>

      <div className="field">
        <label>Detection signature (JSON)</label>
        <textarea
          rows={8}
          className="mono"
          value={sig}
          onChange={(e) => setSig(e.target.value)}
        />
        <span className="faint" style={{ fontSize: 11 }}>
          <code>triage_signals</code> is the field retrieval matches on — the
          rule codes this family tends to fire. A shared filename may be
          coincidence; a shared behavioural fingerprint rarely is.
        </span>
      </div>

      <div className="field">
        <label>Confidence</label>
        <select
          value={d.confidence}
          onChange={(e) => setD({ ...d, confidence: e.target.value })}
        >
          <option value="suspected">suspected</option>
          <option value="confirmed">confirmed</option>
        </select>
      </div>

      <div className="row">
        <button className="primary" disabled={busy || !d.name || !d.summary} onClick={save}>
          {busy ? "Saving…" : entryId ? "Save changes" : "Create entry"}
        </button>
        <button onClick={onCancel}>Cancel</button>
      </div>
    </div>
  );
}

export function Knowledge() {
  const { data, error, loading, reload } =
    useApi<{ implemented: boolean; entries: Entry[] }>("/knowledge");
  const [open, setOpen] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<Entry | null>(null);
  const toast = useToast();

  if (loading) return <Loading />;
  if (error) return <ErrorBox error={error} />;

  const entries = data?.entries ?? [];

  async function remove(e: Entry) {
    try {
      await api(`/knowledge/${e.id}`, { method: "DELETE" });
      toast({ kind: "info", title: `Deleted ${e.slug}` });
      reload();
    } catch {
      toast({ kind: "error", title: "Could not delete this entry" });
    }
  }

  function draftFrom(e: Entry): Draft {
    return {
      slug: e.slug, name: e.name, family: e.family || "", summary: e.summary,
      components: e.components || [],
      detection_signature: e.detection_signature || {},
      relationships: e.relationships || "",
      recommended_response: (e.recommended_response || []).map((r: any) =>
        typeof r === "string" ? r : JSON.stringify(r)
      ),
      confidence: e.confidence,
      origin_incident_id: e.origin_incident_id,
    };
  }

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Knowledge base</h2>
          <p>Malware families, their components and how they persist.</p>
        </div>
        <Can
          resource="knowledge_base"
          verb="create"
          label="New entry"
          className="primary"
          onClick={() => { setEditing(null); setCreating(true); }}
        />
      </div>

      <div className="notice" style={{ marginBottom: 16 }}>
        <strong>This does not affect detection.</strong>
        <div className="dim" style={{ marginTop: 4 }}>
          Triage never reads these entries — only the analyzer retrieves them
          into its prompt. A bigger knowledge base produces better explanations
          and better "check this too" suggestions. It does not change what gets
          caught.
        </div>
      </div>

      {creating && (
        <Editor
          initial={BLANK}
          onDone={() => { setCreating(false); reload(); }}
          onCancel={() => setCreating(false)}
        />
      )}

      {editing && (
        <Editor
          initial={draftFrom(editing)}
          entryId={editing.id}
          onDone={() => { setEditing(null); reload(); }}
          onCancel={() => setEditing(null)}
        />
      )}

      {!entries.length ? (
        <div className="empty">
          <h3>No entries</h3>
          <p>Seeded entries install with migration 006.</p>
        </div>
      ) : (
        entries.map((e) => (
          <div className="card" key={e.id} style={{ marginBottom: 12 }}>
            <div
              className="row"
              style={{ cursor: "pointer", flexWrap: "wrap" }}
              onClick={() => setOpen(open === e.id ? null : e.id)}
            >
              <strong>{e.name}</strong>
              <span className="pill neutral mono">{e.slug}</span>
              {e.family && <span className="pill info">{e.family}</span>}
              <span className={`pill ${e.confidence === "confirmed" ? "ok" : "warn"}`}>
                {e.confidence}
              </span>
              {e.source === "learned_from_incident" && (
                <span className="pill info">from an incident</span>
              )}
              <span className="spacer" />
              <span className="faint" style={{ fontSize: 12 }}>
                {open === e.id ? "collapse" : "expand"}
              </span>
            </div>
            <p className="dim" style={{ fontSize: 13, marginBottom: 0 }}>{e.summary}</p>

            {open === e.id && (
              <div style={{ marginTop: 16 }}>
                {e.components?.length > 0 && (
                  <>
                    <div className="label" style={{ marginBottom: 8 }}>Components</div>
                    <div className="table-wrap" style={{ marginBottom: 14 }}>
                      <table>
                        <thead><tr><th>Role</th><th>What</th><th>Behaviour</th></tr></thead>
                        <tbody>
                          {e.components.map((c: any, n: number) => (
                            <tr key={n}>
                              <td className="mono">{c.role}</td>
                              <td className="dim">{c.filename || c.pattern || "–"}</td>
                              <td className="dim">
                                {c.notes || c.behavior || c.typical_path?.join(", ") || "–"}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </>
                )}

                {e.relationships && (
                  <>
                    <div className="label" style={{ marginBottom: 6 }}>Relationships</div>
                    <p className="dim" style={{ fontSize: 13, marginTop: 0 }}>
                      {e.relationships}
                    </p>
                  </>
                )}

                {e.recommended_response?.length > 0 && (
                  <>
                    <div className="label" style={{ marginBottom: 6 }}>Known response</div>
                    <ol className="dim" style={{ fontSize: 13, marginTop: 0 }}>
                      {e.recommended_response.map((r: any, n: number) => (
                        <li key={n}>{typeof r === "string" ? r : JSON.stringify(r)}</li>
                      ))}
                    </ol>
                  </>
                )}

                <div className="label" style={{ marginBottom: 6 }}>Detection signature</div>
                <pre className="payload">
                  {JSON.stringify(e.detection_signature, null, 2)}
                </pre>

                <div className="row" style={{ marginTop: 14 }}>
                  <Can
                    resource="knowledge_base"
                    verb="update"
                    label="Edit"
                    onClick={() => { setCreating(false); setEditing(e); }}
                  />
                  <Can
                    resource="knowledge_base"
                    verb="delete"
                    label="Delete"
                    onClick={() => remove(e)}
                  />
                </div>
              </div>
            )}
          </div>
        ))
      )}
    </>
  );
}

/**
 * "Promote this incident into the knowledge base", for the incident page.
 *
 * The server pre-fills a draft — the triage signal codes in particular, which
 * are what future retrieval matches on and the thing a person is least likely
 * to type from memory. Nothing is saved until the draft is submitted, and the
 * database refuses outright to derive an entry from an untrusted host.
 */
export function PromoteToKnowledge({ incidentId }: { incidentId: string }) {
  const [draft, setDraft] = useState<Draft | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function load() {
    setBusy(true);
    setErr(null);
    try {
      const res = await api<{ draft: Draft }>(
        `/incidents/${incidentId}/knowledge-draft`
      );
      setDraft(res.draft);
    } catch (e: any) {
      const detail = e?.body?.detail;
      setErr(
        typeof detail === "object" ? detail.message
        : "Could not build a draft from this incident."
      );
    } finally {
      setBusy(false);
    }
  }

  if (draft) {
    return (
      <Editor
        initial={draft}
        onDone={() => setDraft(null)}
        onCancel={() => setDraft(null)}
      />
    );
  }

  return (
    <div className="card mt">
      <div className="row" style={{ marginBottom: 8 }}>
        <div className="label">Knowledge base</div>
        <span className="spacer" />
        <Can
          resource="knowledge_base"
          verb="create"
          label={busy ? "Building draft…" : "Write this up"}
          onClick={load}
        />
      </div>
      {err ? (
        <div className="notice bad" style={{ margin: 0 }}>{err}</div>
      ) : (
        <p className="dim" style={{ fontSize: 13, margin: 0 }}>
          Turn this incident into a knowledge-base entry, pre-filled with the
          signals that fired. It improves how future incidents are explained —
          not whether they are caught.
        </p>
      )}
    </div>
  );
}
