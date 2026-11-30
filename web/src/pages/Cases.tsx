import { useState } from "react";
import { ApiError, api, navigate, num, useApi } from "../api";
import { Can } from "../App";
import {
  EntityLink,
  ErrorBox,
  Loading,
  SeverityPill,
  Since,
} from "../components/bits";

/**
 * Cases: one investigation over many hosts.
 *
 * An incident is per-host. A case says nine of them are the same thing,
 * carries the working notes, and holds the values the investigation is about
 * — including values no incident has picked up, which is where the next
 * affected host first becomes visible.
 */

interface CaseRow {
  id: string;
  title: string;
  summary: string | null;
  status: string;
  severity: string;
  opened_at: string;
  closed_at: string | null;
  resolution_note: string | null;
  incident_count: number;
  server_count: number;
  note_count: number;
  entity_count: number;
  max_incident_severity: string | null;
}

interface CaseDetailBody {
  id: string;
  title: string;
  summary: string | null;
  status: string;
  severity: string;
  opened_at: string;
  closed_at: string | null;
  resolution_note: string | null;
  span: { first_incident_at: string | null; last_activity_at: string | null };
  servers: string[];
  incidents: {
    id: string;
    title: string;
    status: string;
    severity: string;
    server_id: string;
    hostname: string;
    opened_at: string;
    closed_at: string | null;
    examined_at: string | null;
    rationale: string | null;
    added_at: string;
  }[];
  entities: {
    entity_type: string;
    value: string;
    note: string | null;
    added_at: string;
    event_count: number;
    server_count: number;
  }[];
  notes: {
    id: string;
    body: string;
    author_label: string | null;
    occurred_at: string | null;
    created_at: string;
  }[];
}

const SEVERITIES = ["info", "low", "medium", "high", "critical"];
const STATUSES = ["open", "contained", "closed"];

const SEV_RANK: Record<string, number> = {
  info: 0, low: 1, medium: 2, high: 3, critical: 4,
};

function StatusPill({ status }: { status: string }) {
  const cls =
    status === "open" ? "bad" : status === "contained" ? "warn" : "neutral";
  return <span className={`pill ${cls}`}>{status}</span>;
}

function err(e: any, fallback: string): string {
  if (e instanceof ApiError && typeof e.body?.detail === "string") {
    return e.body.detail;
  }
  return fallback;
}

// ---------------------------------------------------------------------------
// list
// ---------------------------------------------------------------------------

function NewCase({ onDone }: { onDone: () => void }) {
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ title: "", summary: "", severity: "medium" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function create() {
    setBusy(true);
    setError(null);
    try {
      const r: any = await api("/cases", {
        method: "POST",
        body: JSON.stringify({
          title: form.title.trim(),
          summary: form.summary.trim() || null,
          severity: form.severity,
        }),
      });
      setOpen(false);
      setForm({ title: "", summary: "", severity: "medium" });
      onDone();
      navigate(`/cases/${r.id}`);
    } catch (e) {
      setError(err(e, "Could not open the case."));
    } finally {
      setBusy(false);
    }
  }

  if (!open) {
    return <Can resource="incidents" verb="create" label="Open a case"
                onClick={() => setOpen(true)} />;
  }

  return (
    <div className="card" style={{ marginBottom: 18 }}>
      <div className="label" style={{ marginBottom: 10 }}>Open a case</div>
      {error && <div className="notice bad" style={{ marginBottom: 10 }}>{error}</div>}
      <label>
        <div className="faint" style={{ fontSize: 11 }}>TITLE</div>
        <input
          style={{ width: "100%" }}
          value={form.title}
          placeholder="e.g. web shell across the portal tier"
          onChange={(e) => setForm({ ...form, title: e.target.value })}
        />
      </label>
      <label>
        <div className="faint" style={{ fontSize: 11, marginTop: 10 }}>
          WHAT YOU THINK IS HAPPENING
        </div>
        <textarea
          style={{ width: "100%", minHeight: 70 }}
          value={form.summary}
          placeholder="The working theory. It is expected to be wrong at first."
          onChange={(e) => setForm({ ...form, summary: e.target.value })}
        />
      </label>
      <label>
        <div className="faint" style={{ fontSize: 11, marginTop: 10 }}>
          SEVERITY
        </div>
        <select
          value={form.severity}
          onChange={(e) => setForm({ ...form, severity: e.target.value })}
        >
          {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
      </label>
      <div className="dim" style={{ marginTop: 8, fontSize: 12 }}>
        This is your judgement about the whole thing, not a roll-up. Nine
        medium incidents on nine hosts is not a medium problem, and the worst
        incident's severity is shown next to this one so a disagreement
        between them stays visible.
      </div>
      <div className="row" style={{ marginTop: 12, gap: 8 }}>
        <button onClick={create} disabled={busy || !form.title.trim()}>
          {busy ? "Opening…" : "Open"}
        </button>
        <button onClick={() => { setOpen(false); setError(null); }}>
          Cancel
        </button>
      </div>
    </div>
  );
}

export function Cases() {
  const [status, setStatus] = useState("");
  const { data, error, loading, reload } = useApi<{ cases: CaseRow[] }>(
    `/cases${status ? `?status=${status}` : ""}`,
    [status]
  );

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Cases</h2>
          <p>
            One intrusion is one case, however many hosts it touched.
          </p>
        </div>
        <NewCase onDone={reload} />
      </div>

      <div className="filters">
        <div className="row" style={{ gap: 8 }}>
          <button
            className={status === "" ? "active" : ""}
            onClick={() => setStatus("")}
          >
            all
          </button>
          {STATUSES.map((s) => (
            <button
              key={s}
              className={status === s ? "active" : ""}
              onClick={() => setStatus(s)}
            >
              {s}
            </button>
          ))}
        </div>
      </div>

      {loading && <Loading />}
      {error && <ErrorBox error={error} />}

      {!loading && !error && (
        <div className="card">
          {data?.cases?.length ? (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Case</th><th>Status</th><th>Severity</th>
                    <th>Hosts</th><th>Incidents</th><th>Pinned</th>
                    <th>Notes</th><th>Opened</th>
                  </tr>
                </thead>
                <tbody>
                  {data.cases.map((c) => {
                    const understated =
                      c.max_incident_severity &&
                      SEV_RANK[c.max_incident_severity] > SEV_RANK[c.severity];
                    return (
                      <tr key={c.id}>
                        <td>
                          <a
                            href={`/cases/${c.id}`}
                            onClick={(e) => {
                              e.preventDefault();
                              navigate(`/cases/${c.id}`);
                            }}
                          >
                            {c.title}
                          </a>
                          {c.summary && (
                            <div
                              className="dim trunc"
                              style={{ fontSize: 12, maxWidth: 420 }}
                            >
                              {c.summary}
                            </div>
                          )}
                        </td>
                        <td><StatusPill status={c.status} /></td>
                        <td>
                          <SeverityPill severity={c.severity} />
                          {understated && (
                            <span
                              className="pill warn"
                              style={{ marginLeft: 6 }}
                              title={
                                "An incident in this case is rated " +
                                c.max_incident_severity +
                                ", which is worse than the case itself."
                              }
                            >
                              worst: {c.max_incident_severity}
                            </span>
                          )}
                        </td>
                        <td>
                          {c.server_count > 1
                            ? <strong>{c.server_count}</strong>
                            : <span className="faint">{c.server_count}</span>}
                        </td>
                        <td className="faint">{num(c.incident_count)}</td>
                        <td className="faint">{num(c.entity_count)}</td>
                        <td className="faint">{num(c.note_count)}</td>
                        <td><Since iso={c.opened_at} /></td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="empty">
              <p>No cases.</p>
              <p className="dim" style={{ fontSize: 12 }}>
                Open one when two incidents look like the same event. Until
                then, the only record that they are connected is whatever gets
                typed into their titles.
              </p>
            </div>
          )}
        </div>
      )}
    </>
  );
}

// ---------------------------------------------------------------------------
// detail
// ---------------------------------------------------------------------------

function AttachIncident({ caseId, onDone }: { caseId: string; onDone: () => void }) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState({ incident_id: "", rationale: "" });

  const { data } = useApi<{ incidents: { id: string; title: string; hostname: string }[] }>(
    open ? "/incidents?limit=200" : null,
    [open]
  );

  async function attach() {
    setBusy(true);
    setError(null);
    try {
      await api(`/cases/${caseId}/incidents`, {
        method: "POST",
        body: JSON.stringify({
          incident_id: form.incident_id,
          rationale: form.rationale.trim() || null,
        }),
      });
      setOpen(false);
      setForm({ incident_id: "", rationale: "" });
      onDone();
    } catch (e) {
      setError(err(e, "Could not attach it."));
    } finally {
      setBusy(false);
    }
  }

  if (!open) {
    return <Can resource="incidents" verb="update" label="Attach an incident"
                onClick={() => setOpen(true)} />;
  }

  return (
    <div className="notice" style={{ marginTop: 12 }}>
      {error && <div className="notice bad" style={{ marginBottom: 8 }}>{error}</div>}
      <select
        style={{ width: "100%" }}
        value={form.incident_id}
        onChange={(e) => setForm({ ...form, incident_id: e.target.value })}
      >
        <option value="">choose an incident…</option>
        {(data?.incidents || []).map((i) => (
          <option key={i.id} value={i.id}>
            {i.hostname} — {i.title}
          </option>
        ))}
      </select>
      <input
        style={{ width: "100%", marginTop: 8 }}
        value={form.rationale}
        placeholder="why it belongs — e.g. same ssh key"
        onChange={(e) => setForm({ ...form, rationale: e.target.value })}
      />
      <div className="dim" style={{ marginTop: 6, fontSize: 12 }}>
        Worth writing. Six months later "because the same key was used" is the
        whole value of the link.
      </div>
      <div className="row" style={{ marginTop: 10, gap: 8 }}>
        <button onClick={attach} disabled={busy || !form.incident_id}>
          {busy ? "Attaching…" : "Attach"}
        </button>
        <button onClick={() => { setOpen(false); setError(null); }}>Cancel</button>
      </div>
    </div>
  );
}

function PinEntity({ caseId, onDone }: { caseId: string; onDone: () => void }) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState({ entity_type: "sha256", value: "", note: "" });

  async function pin() {
    setBusy(true);
    setError(null);
    try {
      await api(`/cases/${caseId}/entities`, {
        method: "POST",
        body: JSON.stringify({
          entity_type: form.entity_type,
          value: form.value.trim(),
          note: form.note.trim() || null,
        }),
      });
      setOpen(false);
      setForm({ entity_type: "sha256", value: "", note: "" });
      onDone();
    } catch (e) {
      setError(err(e, "Could not pin it."));
    } finally {
      setBusy(false);
    }
  }

  if (!open) {
    return <Can resource="incidents" verb="update" label="Pin a value"
                onClick={() => setOpen(true)} />;
  }

  return (
    <div className="notice" style={{ marginTop: 12 }}>
      {error && <div className="notice bad" style={{ marginBottom: 8 }}>{error}</div>}
      <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
        <select
          value={form.entity_type}
          onChange={(e) => setForm({ ...form, entity_type: e.target.value })}
        >
          {["ip", "user", "sha256", "path", "port"].map((t) => (
            <option key={t} value={t}>{t}</option>
          ))}
        </select>
        <input
          style={{ flex: 1, minWidth: 220 }}
          value={form.value}
          placeholder="the value"
          onChange={(e) => setForm({ ...form, value: e.target.value })}
        />
      </div>
      <input
        style={{ width: "100%", marginTop: 8 }}
        value={form.note}
        placeholder="where it came from — e.g. the JPCERT advisory"
        onChange={(e) => setForm({ ...form, note: e.target.value })}
      />
      <div className="dim" style={{ marginTop: 6, fontSize: 12 }}>
        It does not have to have been seen yet. A hash from somebody else's
        advisory is worth watching for, and this case's timeline will pick it
        up on any host — including hosts with no incident at all.
      </div>
      <div className="row" style={{ marginTop: 10, gap: 8 }}>
        <button onClick={pin} disabled={busy || !form.value.trim()}>
          {busy ? "Pinning…" : "Pin"}
        </button>
        <button onClick={() => { setOpen(false); setError(null); }}>Cancel</button>
      </div>
    </div>
  );
}

function AddNote({ caseId, onDone }: { caseId: string; onDone: () => void }) {
  const [body, setBody] = useState("");
  const [when, setWhen] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function save() {
    setBusy(true);
    setError(null);
    try {
      await api(`/cases/${caseId}/notes`, {
        method: "POST",
        body: JSON.stringify({
          body: body.trim(),
          // datetime-local gives no zone. Sent as-is; the server reads a
          // naive timestamp as UTC rather than as the database's timezone,
          // which is how a timeline ends up hours out.
          occurred_at: when ? new Date(when).toISOString() : null,
        }),
      });
      setBody("");
      setWhen("");
      onDone();
    } catch (e) {
      setError(err(e, "Could not save the note."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div style={{ marginBottom: 14 }}>
      {error && <div className="notice bad" style={{ marginBottom: 8 }}>{error}</div>}
      <textarea
        style={{ width: "100%", minHeight: 60 }}
        value={body}
        placeholder="what you tried, what you ruled out, who you called"
        onChange={(e) => setBody(e.target.value)}
      />
      <div className="row" style={{ marginTop: 8, gap: 8, flexWrap: "wrap" }}>
        <label>
          <span className="faint" style={{ fontSize: 11, marginRight: 6 }}>
            WHEN IT HAPPENED (OPTIONAL)
          </span>
          <input
            type="datetime-local"
            value={when}
            onChange={(e) => setWhen(e.target.value)}
          />
        </label>
        <span className="spacer" />
        <button onClick={save} disabled={busy || !body.trim()}>
          {busy ? "Saving…" : "Add note"}
        </button>
      </div>
      <div className="dim" style={{ marginTop: 6, fontSize: 12 }}>
        Give a time only if you know it. A note with none stays off the
        timeline rather than claiming it happened when you typed it.
      </div>
    </div>
  );
}

export function CaseDetail({ id }: { id: string }) {
  const { data, error, loading, reload } = useApi<CaseDetailBody>(
    `/cases/${id}`,
    [id]
  );
  const [busy, setBusy] = useState(false);
  const [patchError, setPatchError] = useState<string | null>(null);

  async function setStatus(status: string) {
    setBusy(true);
    setPatchError(null);
    try {
      await api(`/cases/${id}`, {
        method: "PATCH",
        body: JSON.stringify({ status }),
      });
      reload();
    } catch (e) {
      setPatchError(err(e, "Could not change the status."));
    } finally {
      setBusy(false);
    }
  }

  if (loading) return <Loading />;
  if (error) {
    if ((error as ApiError).status === 404) {
      return (
        <div className="notice">
          <strong>Not available.</strong>
          <div className="dim" style={{ marginTop: 4 }}>
            Either there is no such case, or it covers a host you cannot read.
            A case is shown only to someone who can see every host it touches,
            because its title and summary describe the whole estate and there
            is no way to narrow prose to a subset.
          </div>
        </div>
      );
    }
    return <ErrorBox error={error} />;
  }
  if (!data) return null;

  const unseen = data.entities.filter((e) => e.event_count === 0);
  const elsewhere = data.entities.filter(
    (e) => e.server_count > data.servers.length
  );

  return (
    <>
      <div className="page-head">
        <div>
          <h2>{data.title}</h2>
          <p>
            {data.incidents.length} incident
            {data.incidents.length === 1 ? "" : "s"} on {data.servers.length}{" "}
            host{data.servers.length === 1 ? "" : "s"}
            {data.span.first_incident_at && (
              <> · first seen <Since iso={data.span.first_incident_at} /></>
            )}
          </p>
        </div>
        <div className="row" style={{ gap: 8 }}>
          <button onClick={() => navigate(`/timeline?case_id=${id}`)}>
            Timeline
          </button>
        </div>
      </div>

      {patchError && <div className="notice bad">{patchError}</div>}

      <div className="card" style={{ marginBottom: 18 }}>
        <div className="row" style={{ gap: 10, flexWrap: "wrap" }}>
          <StatusPill status={data.status} />
          <SeverityPill severity={data.severity} />
          <span className="spacer" />
          {STATUSES.filter((s) => s !== data.status).map((s) => (
            <Can
              key={s}
              resource="incidents"
              verb="update"
              label={s === "closed" ? "Close" : `Mark ${s}`}
              onClick={() => setStatus(s)}
            />
          ))}
        </div>
        {data.summary && (
          <p style={{ marginTop: 12, marginBottom: 0 }}>{data.summary}</p>
        )}
        {data.resolution_note && (
          <div className="notice" style={{ marginTop: 12 }}>
            <strong>Resolution</strong>
            <div className="dim" style={{ marginTop: 4 }}>
              {data.resolution_note}
            </div>
          </div>
        )}
        {busy && <div className="faint" style={{ marginTop: 8 }}>Saving…</div>}
      </div>

      {/* The two findings a case can produce that nothing else can. */}
      {elsewhere.length > 0 && (
        <div className="notice bad" style={{ marginBottom: 18 }}>
          <strong>
            A pinned value appears on more hosts than this case covers.
          </strong>
          <div className="dim" style={{ marginTop: 6 }}>
            {elsewhere.map((e) => (
              <div key={e.value} style={{ marginBottom: 2 }}>
                <EntityLink type={e.entity_type as any} value={e.value}>
                  <code className="mono">
                    {e.entity_type === "sha256" ? e.value.slice(0, 16) : e.value}
                  </code>
                </EntityLink>{" "}
                on {e.server_count} hosts, against {data.servers.length} in
                this case.
              </div>
            ))}
            Those are the hosts to look at next. Nothing has opened an
            incident for them.
          </div>
        </div>
      )}

      <div className="card" style={{ marginBottom: 18 }}>
        <div className="row" style={{ marginBottom: 10 }}>
          <div className="label">Incidents</div>
          <span className="spacer" />
          <AttachIncident caseId={id} onDone={reload} />
        </div>
        {data.incidents.length ? (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Host</th><th>Incident</th><th>Severity</th>
                  <th>Status</th><th>Why it belongs</th><th>Opened</th><th></th>
                </tr>
              </thead>
              <tbody>
                {data.incidents.map((i) => (
                  <tr key={i.id}>
                    <td className="mono faint">{i.hostname}</td>
                    <td>
                      <a
                        href={`/incidents/${i.id}`}
                        onClick={(e) => {
                          e.preventDefault();
                          navigate(`/incidents/${i.id}`);
                        }}
                      >
                        {i.title}
                      </a>
                    </td>
                    <td><SeverityPill severity={i.severity} /></td>
                    <td><span className="pill neutral">{i.status}</span></td>
                    <td className="dim" style={{ fontSize: 12 }}>
                      {i.rationale || <span className="faint">—</span>}
                    </td>
                    <td><Since iso={i.opened_at} /></td>
                    <td className="right">
                      <Can
                        resource="incidents"
                        verb="update"
                        label="Detach"
                        onClick={async () => {
                          await api(`/cases/${id}/incidents/${i.id}`, {
                            method: "DELETE",
                          });
                          reload();
                        }}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="empty">
            <p>No incidents attached yet.</p>
          </div>
        )}
      </div>

      <div className="card" style={{ marginBottom: 18 }}>
        <div className="row" style={{ marginBottom: 10 }}>
          <div className="label">Values this case is about</div>
          <span className="spacer" />
          <PinEntity caseId={id} onDone={reload} />
        </div>
        {data.entities.length ? (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Kind</th><th>Value</th><th>Seen</th>
                  <th>Hosts</th><th>Where it came from</th><th></th>
                </tr>
              </thead>
              <tbody>
                {data.entities.map((e) => (
                  <tr key={`${e.entity_type}:${e.value}`}>
                    <td><span className="pill neutral">{e.entity_type}</span></td>
                    <td className="mono" style={{ wordBreak: "break-all" }}>
                      {/* Hashes are shortened here as they are everywhere
                          else; the whole value is on the link and in the
                          pivot it opens. A column of 64-character hex makes
                          the three readable columns unreadable. */}
                      <EntityLink type={e.entity_type as any} value={e.value}>
                        {e.entity_type === "sha256"
                          ? e.value.slice(0, 16)
                          : e.value}
                      </EntityLink>
                    </td>
                    <td>
                      {e.event_count === 0 ? (
                        <span className="pill neutral" title="Not observed yet">
                          watching
                        </span>
                      ) : (
                        <span className="faint">{num(e.event_count)}</span>
                      )}
                    </td>
                    <td
                      className={
                        e.server_count > data.servers.length ? "" : "faint"
                      }
                    >
                      {e.server_count > data.servers.length ? (
                        <strong>{e.server_count}</strong>
                      ) : (
                        e.server_count
                      )}
                    </td>
                    <td className="dim" style={{ fontSize: 12 }}>
                      {e.note || <span className="faint">—</span>}
                    </td>
                    <td className="right">
                      <Can
                        resource="incidents"
                        verb="update"
                        label="Unpin"
                        onClick={async () => {
                          const qs = new URLSearchParams({
                            entity_type: e.entity_type,
                            value: e.value,
                          });
                          await api(`/cases/${id}/entities?${qs}`, {
                            method: "DELETE",
                          });
                          reload();
                        }}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="empty">
            <p>Nothing pinned.</p>
            <p className="dim" style={{ fontSize: 12 }}>
              Pin the addresses, hashes and paths the investigation is about.
              They do not have to have been seen yet, and the case will watch
              every host for them — not only the ones already attached.
            </p>
          </div>
        )}
        {unseen.length > 0 && (
          <div className="dim" style={{ marginTop: 10, fontSize: 12 }}>
            {unseen.length} pinned value
            {unseen.length === 1 ? " has" : "s have"} never been observed on
            any host you can read. That is a watch item, not a finding.
          </div>
        )}
      </div>

      <div className="card">
        <div className="label" style={{ marginBottom: 10 }}>Notes</div>
        <AddNote caseId={id} onDone={reload} />
        {data.notes.length ? (
          data.notes.map((n) => (
            <div
              key={n.id}
              style={{
                borderTop: "1px solid var(--border)",
                padding: "10px 0",
              }}
            >
              <div style={{ whiteSpace: "pre-wrap" }}>{n.body}</div>
              <div className="faint" style={{ fontSize: 11, marginTop: 4 }}>
                {n.author_label || "unattributed"}
                {" · written "}
                <Since iso={n.created_at} />
                {n.occurred_at && (
                  <>
                    {" · happened "}
                    <Since iso={n.occurred_at} />
                  </>
                )}
              </div>
            </div>
          ))
        ) : (
          <div className="empty">
            <p>No notes.</p>
            <p className="dim" style={{ fontSize: 12 }}>
              This is the running account of the investigation — what was
              tried, what was ruled out. Most of it belongs in no report,
              which is why it is not a finding on one of the incidents.
            </p>
          </div>
        )}
      </div>
    </>
  );
}
