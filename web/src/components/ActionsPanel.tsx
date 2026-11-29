import { useState } from "react";
import { api, useApi, useAuth, useLive } from "../api";
import { Can, useToast } from "../App";
import { Since } from "./bits";

interface Job {
  id: string;
  server_id: string;
  hostname: string | null;
  incident_id: string | null;
  action_id: string;
  summary: string;
  params: Record<string, any>;
  kind: string;
  status: string;
  proposed_by: string;
  proposed_by_email: string | null;
  approved_by_email: string | null;
  rationale: string | null;
  approved_at: string | null;
  dispatched_at: string | null;
  completed_at: string | null;
  expires_at: string;
  exit_code: number | null;
  result: any;
  error: string | null;
  created_at: string;
}

interface JobList {
  implemented: boolean;
  destructive_enabled: boolean;
  jobs: Job[];
}

interface LibraryAction {
  id: string;
  kind: string;
  summary: string;
  params: { name: string; type: string; description: string }[];
}

export function StatusPill({ status }: { status: string }) {
  const cls =
    status === "succeeded" ? "ok"
    : status === "failed" ? "bad"
    : status === "approved" || status === "dispatched" || status === "running" ? "info"
    : status === "proposed" ? "warn"
    : "neutral";
  return <span className={`pill ${cls}`}>{status}</span>;
}

function KindPill({ kind }: { kind: string }) {
  return (
    <span className={`pill ${kind === "destructive" ? "bad" : "neutral"}`}>
      {kind}
    </span>
  );
}

/**
 * One job, with the approval flow attached.
 *
 * Approving is the moment a human takes responsibility for something running
 * as root on a production server, so the confirmation states plainly what
 * will run, where, and — for destructive actions — that it cannot be undone.
 * A dialog nobody reads is a dialog that provides no safety, so this one is
 * short and specific rather than long and general.
 */
function JobRow({ job, onChanged }: { job: Job; onChanged: () => void }) {
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState(false);
  const toast = useToast();

  const terminal = ["succeeded", "failed", "expired", "cancelled"].includes(job.status);

  async function act(what: "approve" | "cancel") {
    setBusy(true);
    try {
      await api(`/jobs/${job.id}/${what}`, {
        method: "POST",
        body: JSON.stringify({ note: null }),
      });
      toast({
        kind: "info",
        title: what === "approve" ? "Approved" : "Cancelled",
        body: what === "approve"
          ? "The agent collects it on its next check, within about two minutes."
          : undefined,
      });
      setConfirming(false);
      onChanged();
    } catch (e: any) {
      const detail = e?.body?.detail;
      toast({
        kind: "error",
        title: what === "approve" ? "Not approved" : "Could not cancel",
        body: typeof detail === "object" ? detail.message
          : typeof detail === "string" ? detail : undefined,
      });
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <tr>
        <td><StatusPill status={job.status} /></td>
        <td><KindPill kind={job.kind} /></td>
        <td>
          <div className="mono">{job.action_id}</div>
          <div className="faint mono" style={{ fontSize: 11 }}>
            {JSON.stringify(job.params)}
          </div>
        </td>
        <td className="dim">{job.hostname}</td>
        <td className="dim" style={{ fontSize: 12 }}>
          {job.proposed_by === "llm" ? "model" : job.proposed_by_email || "—"}
          {job.approved_by_email && (
            <div className="faint">approved by {job.approved_by_email}</div>
          )}
        </td>
        <td className="dim"><Since iso={job.created_at} /></td>
        <td>
          <div className="row">
            {job.status === "proposed" && (
              <Can
                resource="action_jobs"
                verb={job.kind === "destructive"
                  ? "approve_destructive" : "approve_investigative"}
                serverId={job.server_id}
                label="Approve"
                className={job.kind === "destructive" ? "" : "primary"}
                onClick={() => setConfirming(true)}
              />
            )}
            {!terminal && (
              <Can
                resource="action_jobs"
                verb="update"
                serverId={job.server_id}
                label="Cancel"
                onClick={() => act("cancel")}
              />
            )}
            {(job.result || job.error) && (
              <button onClick={() => setOpen(!open)}>
                {open ? "Hide" : "Result"}
              </button>
            )}
          </div>
        </td>
      </tr>

      {confirming && (
        <tr>
          <td colSpan={7}>
            <div className={`notice ${job.kind === "destructive" ? "bad" : ""}`}>
              <strong>
                {job.kind === "destructive"
                  ? "This will change the server"
                  : "Approve this investigation?"}
              </strong>
              <p className="dim" style={{ fontSize: 13, margin: "8px 0" }}>
                <code className="mono">{job.action_id}</code>{" "}
                {Object.entries(job.params).map(([k, v]) => (
                  <span key={k} className="mono">{k}={String(v)} </span>
                ))}
                on <strong>{job.hostname}</strong>.
              </p>
              <p className="dim" style={{ fontSize: 13 }}>{job.summary}</p>
              {job.kind === "destructive" ? (
                <p className="dim" style={{ fontSize: 13 }}>
                  This cannot be undone from here. The server must also have
                  destructive actions enabled locally, or its executor will
                  refuse the job and say so.
                </p>
              ) : (
                <p className="dim" style={{ fontSize: 13 }}>
                  Read-only. It collects information and changes nothing.
                </p>
              )}
              <div className="row">
                <button
                  className={job.kind === "destructive" ? "" : "primary"}
                  disabled={busy}
                  onClick={() => act("approve")}
                >
                  {busy ? "Approving…" : `Yes, run ${job.action_id}`}
                </button>
                <button onClick={() => setConfirming(false)}>Cancel</button>
              </div>
            </div>
          </td>
        </tr>
      )}

      {open && (
        <tr>
          <td colSpan={7}>
            {job.error && (
              <div className="notice bad" style={{ marginBottom: 8 }}>
                <strong>
                  {job.error.includes("executor")
                    ? "Refused by the server"
                    : "Failed"}
                </strong>
                <div className="dim mono" style={{ fontSize: 12, marginTop: 4 }}>
                  {job.error}
                </div>
              </div>
            )}
            {/* Result content came from a monitored server. React escapes it;
                it is shown as data, never interpreted. */}
            {job.result && (
              <pre className="payload">{JSON.stringify(job.result, null, 2)}</pre>
            )}
          </td>
        </tr>
      )}
    </>
  );
}

function JobTable({ jobs, onChanged }: { jobs: Job[]; onChanged: () => void }) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th style={{ width: 90 }}>Status</th>
            <th style={{ width: 90 }}>Kind</th>
            <th>Action</th>
            <th style={{ width: 110 }}>Host</th>
            <th style={{ width: 150 }}>Who</th>
            <th style={{ width: 90 }}>Created</th>
            <th style={{ width: 210 }}></th>
          </tr>
        </thead>
        <tbody>
          {jobs.map((j) => (
            <JobRow key={j.id} job={j} onChanged={onChanged} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

/**
 * Actions for one incident: what the model suggested, and what has run.
 *
 * The model's suggestions are text on an analysis until a person clicks. That
 * click is the only way one becomes a job, and the job still needs approving
 * afterwards — proposing and approving are separate on purpose, so "I meant
 * to look at that later" cannot become "it ran".
 */
export function ActionsPanel({
  incidentId,
  serverId,
}: {
  incidentId: string;
  serverId: string;
}) {
  const live = useLive();
  const { data, reload } = useApi<JobList>(
    `/jobs?incident_id=${incidentId}`, [live.incidents_at]
  );
  // Fetched here rather than passed in, so the panel stays correct when an
  // analysis completes while the page is open — which, now that the stream
  // exists, happens while somebody is looking at it.
  const { data: analysis } = useApi<{ analysis: any }>(
    `/incidents/${incidentId}/analysis`, [live.analyses_at]
  );
  const suggestions = (analysis?.analysis?.recommended_actions ?? []) as {
    action_id: string; params: Record<string, any>; rationale: string;
  }[];
  const [busy, setBusy] = useState<string | null>(null);
  const toast = useToast();

  async function propose(action_id: string, params: Record<string, any>,
                         rationale: string | null) {
    setBusy(action_id + JSON.stringify(params));
    try {
      await api("/jobs", {
        method: "POST",
        body: JSON.stringify({
          server_id: serverId, action_id, params, incident_id: incidentId,
          rationale,
        }),
      });
      toast({
        kind: "info",
        title: "Queued for approval",
        body: "Nothing runs until someone approves it.",
      });
      reload();
    } catch (e: any) {
      const detail = e?.body?.detail;
      toast({
        kind: "error",
        title: "Could not queue that action",
        body: typeof detail === "object" ? detail.message
          : typeof detail === "string" ? detail : undefined,
      });
    } finally {
      setBusy(null);
    }
  }

  const jobs = data?.jobs ?? [];
  const queued = new Set(jobs.map((j) => j.action_id + JSON.stringify(j.params)));
  const pending = suggestions.filter(
    (s) => !queued.has(s.action_id + JSON.stringify(s.params))
  );

  return (
    <div className="card mt">
      <div className="row" style={{ marginBottom: 10, flexWrap: "wrap" }}>
        <div className="label">Actions</div>
        {data && !data.destructive_enabled && (
          <span className="pill neutral" title="CYGNUS_ENABLE_DESTRUCTIVE is not set">
            destructive disabled
          </span>
        )}
        <span className="spacer" />
        <button onClick={reload}>Refresh</button>
      </div>

      {pending.length > 0 && (
        <>
          <p className="dim" style={{ fontSize: 13, marginTop: 0 }}>
            The model suggested these. They are text until you queue one, and
            queuing still leaves it waiting for an approval.
          </p>
          <div className="table-wrap" style={{ marginBottom: 14 }}>
            <table>
              <tbody>
                {pending.map((s, n) => (
                  <tr key={n}>
                    <td className="mono" style={{ width: 170 }}>{s.action_id}</td>
                    <td className="mono faint" style={{ width: 200, fontSize: 11 }}>
                      {JSON.stringify(s.params)}
                    </td>
                    <td className="dim">{s.rationale}</td>
                    <td style={{ width: 110 }}>
                      <Can
                        resource="action_jobs"
                        verb="create"
                        serverId={serverId}
                        label={
                          busy === s.action_id + JSON.stringify(s.params)
                            ? "Queuing…" : "Queue"
                        }
                        onClick={() => propose(s.action_id, s.params, s.rationale)}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {jobs.length > 0 ? (
        <JobTable jobs={jobs} onChanged={reload} />
      ) : (
        <p className="dim" style={{ fontSize: 13, margin: 0 }}>
          No actions have been queued for this incident.
        </p>
      )}

      <p className="faint" style={{ fontSize: 12, marginTop: 12, marginBottom: 0 }}>
        Every action comes from a fixed list in code — none of them accepts a
        command. The monitored server re-checks each job against its own copy
        of that list and refuses anything else, which is what still protects it
        if this control plane is ever compromised.
      </p>
    </div>
  );
}

/**
 * Fleet-wide job list, plus the manual composer.
 */
export function Jobs() {
  const live = useLive();
  const { me } = useAuth();
  const { data, error, loading, reload } = useApi<JobList>(
    "/jobs", [live.incidents_at, live.servers_at]
  );
  const { data: library } = useApi<{
    destructive_enabled: boolean; actions: LibraryAction[];
  }>("/actions/library");
  const { data: servers } = useApi<any[]>("/servers");

  const [composing, setComposing] = useState(false);
  const [serverId, setServerId] = useState("");
  const [actionId, setActionId] = useState("");
  const [values, setValues] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const toast = useToast();

  if (loading) return <div className="empty"><p>Loading…</p></div>;

  const jobs = data?.jobs ?? [];
  const actions = library?.actions ?? [];
  const chosen = actions.find((a) => a.id === actionId);

  async function submit() {
    if (!chosen) return;
    setBusy(true);
    const params: Record<string, any> = {};
    for (const p of chosen.params) {
      params[p.name] = p.type === "int"
        ? parseInt(values[p.name] || "0", 10)
        : values[p.name] || "";
    }
    try {
      await api("/jobs", {
        method: "POST",
        body: JSON.stringify({ server_id: serverId, action_id: actionId, params }),
      });
      toast({ kind: "info", title: "Queued for approval" });
      setComposing(false);
      setValues({});
      reload();
    } catch (e: any) {
      const detail = e?.body?.detail;
      toast({
        kind: "error",
        title: "Could not queue that action",
        body: typeof detail === "object" ? detail.message
          : typeof detail === "string" ? detail : undefined,
      });
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Actions</h2>
          <p>Allow-listed work on monitored servers. Nothing runs unapproved.</p>
        </div>
        <button className="primary" onClick={() => setComposing(!composing)}>
          {composing ? "Close" : "New action"}
        </button>
      </div>

      {library && !library.destructive_enabled && (
        <div className="notice" style={{ marginBottom: 16 }}>
          <strong>Destructive actions are switched off</strong>
          <div className="dim" style={{ marginTop: 4 }}>
            <code>kill_process</code>, <code>quarantine_file</code> and{" "}
            <code>disable_cron_entry</code> cannot be queued. Set{" "}
            <code>CYGNUS_ENABLE_DESTRUCTIVE=true</code> and restart the api
            container to allow them. Each monitored server must also opt in
            separately in <code>/etc/cygnus/executor.conf</code> — one switch
            here is not enough, on purpose.
          </div>
        </div>
      )}

      {composing && (
        <div className="card" style={{ marginBottom: 18 }}>
          <div className="label" style={{ marginBottom: 12 }}>New action</div>
          <div className="filters">
            <div style={{ minWidth: 220 }}>
              <label>Server</label>
              <select value={serverId} onChange={(e) => setServerId(e.target.value)}>
                <option value="">choose…</option>
                {(servers ?? []).map((s: any) => (
                  <option key={s.id} value={s.id}>{s.hostname}</option>
                ))}
              </select>
            </div>
            <div style={{ minWidth: 240 }}>
              <label>Action</label>
              <select
                value={actionId}
                onChange={(e) => { setActionId(e.target.value); setValues({}); }}
              >
                <option value="">choose…</option>
                {actions.map((a) => (
                  <option
                    key={a.id}
                    value={a.id}
                    disabled={a.kind === "destructive" && !library?.destructive_enabled}
                  >
                    {a.id} ({a.kind})
                  </option>
                ))}
              </select>
            </div>
          </div>

          {chosen && (
            <>
              <p className="dim" style={{ fontSize: 13 }}>{chosen.summary}</p>
              {chosen.params.map((p) => (
                <div className="field" key={p.name}>
                  <label>{p.name} — {p.description}</label>
                  <input
                    value={values[p.name] ?? ""}
                    inputMode={p.type === "int" ? "numeric" : "text"}
                    placeholder={p.type === "path" ? "/absolute/path" : p.type}
                    onChange={(e) =>
                      setValues({ ...values, [p.name]: e.target.value })
                    }
                  />
                </div>
              ))}
              <Can
                resource="action_jobs"
                verb="create"
                serverId={serverId || null}
                label={busy ? "Queuing…" : "Queue for approval"}
                className="primary"
                onClick={submit}
              />
            </>
          )}
        </div>
      )}

      {error ? (
        <div className="notice bad">
          You don't have permission to read action jobs.
        </div>
      ) : jobs.length ? (
        <JobTable jobs={jobs} onChanged={reload} />
      ) : (
        <div className="empty">
          <h3>No actions yet</h3>
          <p>
            Queue one from an incident, or with the button above. Every action
            comes from a fixed list in code, and the monitored server checks it
            again against its own copy before running anything.
          </p>
        </div>
      )}
    </>
  );
}
