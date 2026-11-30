import { useEffect, useState } from "react";
import { Server, api, navigate, useApi, useAuth, useLive } from "../api";
import {
  ErrorBox,
  EventPill,
  Loading,
  PayloadEntities,
  SeverityPill,
  Since,
} from "../components/bits";
import { AnalysisPanel } from "../components/AnalysisPanel";
import { ReportPanel } from "./Reports";
import { PromoteToKnowledge } from "./Knowledge";
import { ActionsPanel } from "../components/ActionsPanel";
import { AttackMap } from "../components/AttackMap";
import { FindingsPanel } from "../components/FindingsPanel";

interface Reason { code: string; weight: number; detail: string }

interface Incident {
  id: string;
  server_id: string;
  hostname: string;
  trust: string;
  title: string;
  status: string;
  severity: string;
  score: number;
  reasons: Reason[];
  opened_at: string;
  last_seen_at: string | null;
  closed_at: string | null;
  examined_at?: string | null;
  kb_entry_id?: string | null;
  resolution_note?: string | null;
}

/**
 * How an incident ends, and why there are four ways rather than two.
 *
 * Each disposition implies a different next action, and collapsing any two
 * of them destroys the signal that says which action to take:
 *
 *   examined        real, understood, on the record   -> write it up
 *   resolved        real, and dealt with              -> nothing
 *   benign          real, and authorised              -> suppress the identity
 *   false positive  the rule was wrong                -> fix the rule
 *
 * `benign` and `false positive` are the pair people conflate. Eight
 * incidents on kp1 came from an empty rpmdb reporting every daemon as
 * unpackaged — the rule was wrong. Twenty-eight on tenggirivm-c came from a
 * composer install landing a vendored libsvm tree in a webroot with the
 * executable bit set — the rule was right and the activity was authorised.
 * Filing the second as a false positive teaches the next person that
 * executable_dropped_in_webroot is unreliable, and the person after that
 * deletes it.
 *
 * Nothing is deleted by any of these. Everything stays on a tab.
 */
const DISPOSITIONS = [
  {
    status: "examined",
    label: "Examined",
    hint: "real and understood. Leaves the queue, keeps its own tab, and can be written up into the knowledge base.",
    needsNote: false,
    notePrompt: "",
  },
  {
    status: "resolved",
    label: "Resolved",
    hint: "real, and dealt with. Nothing further to do.",
    needsNote: false,
    notePrompt: "",
  },
  {
    status: "benign",
    label: "Benign",
    hint: "the rule was right; the activity was authorised here.",
    needsNote: true,
    notePrompt: "Who authorised this, and what was it? e.g. \"composer deploy, vendor tree lands 0755\"",
  },
  {
    status: "false_positive",
    label: "False positive",
    hint: "the rule was wrong. Worth fixing in the rules rather than silencing.",
    needsNote: true,
    notePrompt: "What did the rule get wrong? e.g. \"empty rpmdb chosen over dpkg; every daemon reported unpackaged\"",
  },
];

function DispositionControls({
  incident,
  onChanged,
  preset,
  onPresetConsumed,
}: {
  incident: Incident;
  onChanged: () => void;
  /** Filled in by "Use this" on the model's suggestion. Never submitted. */
  preset?: { status: string; note: string } | null;
  onPresetConsumed?: () => void;
}) {
  const { can } = useAuth();
  const [open, setOpen] = useState(false);
  // Which disposition is being written. Chosen FIRST, because the form
  // cannot ask the right questions until it knows what it is asking about —
  // the earlier version showed one note box and a suppress checkbox next to
  // four buttons, so the checkbox sat there doing nothing for three of them.
  const [pick, setPick] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const [suppress, setSuppress] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  // A suggestion arriving opens the panel with that outcome selected and the
  // model's sentence in the note, and then gets out of the way. It is
  // consumed rather than held, so a later edit by the operator is not
  // overwritten the next time this component renders.
  useEffect(() => {
    if (!preset) return;
    setOpen(true);
    setPick(preset.status);
    setNote(preset.note);
    setSuppress(false);      // never pre-ticked: silencing is the operator's
    setErr(null);
    onPresetConsumed?.();
  }, [preset]);

  // AFTER every hook. A `return null` above a useEffect is a conditional
  // hook: React counts hooks by call order, so a viewer without the update
  // grant renders one fewer than an operator does and the next render
  // throws. TypeScript cannot see it — the compiler is happy either way.
  if (!can("incidents", "update", incident.server_id)) return null;

  const chosen = DISPOSITIONS.find((d) => d.status === pick) || null;
  const noteMissing = !!chosen?.needsNote && !note.trim();

  function reset() {
    setOpen(false);
    setPick(null);
    setNote("");
    setSuppress(false);
    setErr(null);
  }

  async function send(status: string) {
    setBusy(true);
    setErr(null);
    try {
      const res = await api<{ status: string; suppressed: number }>(
        `/incidents/${incident.id}/status`,
        {
          method: "POST",
          body: JSON.stringify({
            status,
            note: note.trim() || null,
            // Only ever sent for benign. The server refuses it elsewhere
            // regardless; this keeps the request honest about what was asked.
            suppress: status === "benign" && suppress,
          }),
        }
      );
      reset();
      if (res.suppressed) {
        setMsg(
          `${res.suppressed} identit${res.suppressed === 1 ? "y" : "ies"} suppressed — this will not reopen for the same files.`
        );
      }
      onChanged();
    } catch (e: any) {
      setErr(
        typeof e?.body?.detail === "string" ? e.body.detail : "Could not save."
      );
    } finally {
      setBusy(false);
    }
  }

  if (incident.closed_at || incident.examined_at) {
    return (
      <button onClick={() => send("open")} disabled={busy}>
        {busy ? "Reopening…" : "Reopen"}
      </button>
    );
  }

  if (!open) {
    return (
      <>
        {msg && <span className="pill ok" style={{ marginRight: 8 }}>{msg}</span>}
        <button onClick={() => setOpen(true)}>Set disposition</button>
      </>
    );
  }

  return (
    <div className="resolve-box">
      <div className="label" style={{ marginBottom: 8 }}>
        What was the outcome?
      </div>

      <div className="choices">
        {DISPOSITIONS.map((d) => (
          <label
            key={d.status}
            className={pick === d.status ? "choice picked" : "choice"}
          >
            <input
              type="radio"
              name={`disp-${incident.id}`}
              checked={pick === d.status}
              onChange={() => {
                setPick(d.status);
                setErr(null);
                if (d.status !== "benign") setSuppress(false);
              }}
            />
            <span>
              <strong>{d.label}</strong>
              <span className="dim"> — {d.hint}</span>
            </span>
          </label>
        ))}
      </div>

      {chosen && (
        <>
          <textarea
            rows={2}
            style={{ marginTop: 10 }}
            placeholder={
              chosen.needsNote
                ? chosen.notePrompt
                : "Anything worth recording? (optional)"
            }
            value={note}
            onChange={(e) => setNote(e.target.value)}
            maxLength={4000}
          />

          {/* Only for benign, because it only does anything for benign. The
              server refuses to suppress from a false positive: a rule that
              is wrong must be fixed, and silencing it would hide the next
              genuine hit on the same identity too. */}
          {chosen.status === "benign" && (
            <label className="check" style={{ margin: "2px 0 8px" }}>
              <input
                type="checkbox"
                checked={suppress}
                onChange={(e) => setSuppress(e.target.checked)}
              />
              <span>
                Also suppress these identities — stops the same authorised
                files or processes opening this incident again.
              </span>
            </label>
          )}
        </>
      )}

      {err && <div className="err" style={{ margin: "6px 0" }}>{err}</div>}

      <div className="row" style={{ gap: 6, marginTop: 8 }}>
        <button
          onClick={() => chosen && send(chosen.status)}
          disabled={busy || !chosen || noteMissing}
          title={
            !chosen ? "Pick an outcome first"
            : noteMissing ? "This one needs a note"
            : ""
          }
        >
          {busy ? "Saving…" : chosen ? `Mark ${chosen.label.toLowerCase()}` : "Save"}
        </button>
        <button className="ghost" onClick={reset}>
          Cancel
        </button>
        {noteMissing && (
          <span className="faint" style={{ fontSize: 12, alignSelf: "center" }}>
            {chosen?.label} needs a note — it is a claim somebody else has to
            be able to check.
          </span>
        )}
      </div>
    </div>
  );
}

/**
 * One button: this investigation becomes a knowledge-base entry.
 *
 * Only offered once an incident has been examined, because a knowledge base
 * filled from unexamined incidents is a knowledge base of guesses — and
 * because the server refuses anything else, including anything filed benign
 * or as a false positive.
 */
function PromoteButton({
  incident,
  onChanged,
}: {
  incident: Incident;
  onChanged: () => void;
}) {
  const { can } = useAuth();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [done, setDone] = useState<{ slug: string } | null>(null);

  if (!can("knowledge_base", "create", incident.server_id)) return null;
  if (incident.status !== "examined" && incident.status !== "resolved") return null;

  if (incident.kb_entry_id || done) {
    return (
      <a
        href="/knowledge"
        onClick={(e) => { e.preventDefault(); navigate("/knowledge"); }}
      >
        Written up{done ? ` as ${done.slug}` : ""} →
      </a>
    );
  }

  async function go() {
    setBusy(true);
    setErr(null);
    try {
      const res = await api<{ slug: string }>(
        `/incidents/${incident.id}/knowledge`, { method: "POST" }
      );
      setDone({ slug: res.slug });
      onChanged();
    } catch (e: any) {
      const d = e?.body?.detail;
      setErr(typeof d === "object" ? d.message : typeof d === "string" ? d : "Could not write this up.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      {err && <span className="pill bad" style={{ marginRight: 8 }}>{err}</span>}
      <button onClick={go} disabled={busy}>
        {busy ? "Writing up…" : "Add to knowledge base"}
      </button>
    </>
  );
}

const DISPOSITION_LABEL: Record<string, string> = {
  examined: "examined",
  resolved: "resolved",
  benign: "benign",
  false_positive: "false positive",
};

/**
 * Severity and disposition are different questions, and the list was
 * answering the wrong one.
 *
 *   severity     how bad this would be IF REAL. Set by the rules, from the
 *                evidence. It is a property of what was observed.
 *   disposition  what a person decided it actually was. A property of the
 *                investigation.
 *
 * An incident can perfectly well be "scored high, decided benign" — the
 * twenty-seven libsvm files were exactly that, and the rules were right
 * about every one of them. So the severity is NOT rewritten when somebody
 * files a disposition: doing that would erase what the detector said, and
 * let "we decided it was fine" quietly rewrite the record it was judging.
 *
 * But the list still led with a red HIGH badge on all twenty-seven after
 * they had been dealt with, which is the same lie in the other direction.
 * Red has to mean "this needs you now". Once a decision exists, the
 * decision leads and the score becomes the footnote it has become.
 */
function StatusCell({ incident }: { incident: Incident }) {
  const decided = incident.closed_at || incident.examined_at;
  if (!decided) return <SeverityPill severity={incident.severity} />;

  const label = DISPOSITION_LABEL[incident.status] || incident.status;
  return (
    <div>
      <span className={`pill ${incident.status === "examined" ? "info" : "neutral"}`}>
        {label}
      </span>
      <div
        className="faint"
        style={{ fontSize: 10.5, marginTop: 3 }}
        title="What the rules scored it. Kept as the record of what was observed, not as a claim about what it turned out to be."
      >
        scored {incident.severity}
      </div>
    </div>
  );
}

const SEVERITIES = ["critical", "high", "medium", "low", "info"];

/**
 * Nothing is ever deleted or hidden — it moves to a tab.
 *
 * Membership is computed server-side from the timestamps rather than from
 * the status word, so an incident can never appear under two tabs at once.
 */
const TABS = [
  { key: "open", label: "Open",
    hint: "Not yet examined and not closed. The live queue." },
  { key: "examined", label: "Examined",
    hint: "Real and understood, off the queue but not filed away. This is the set you come back to in order to write something up." },
  { key: "closed", label: "Closed",
    hint: "Resolved, benign or false positive. Kept, searchable and reopenable." },
  { key: "all", label: "All", hint: "Everything, in any state." },
];

/**
 * The incident list, filtered, with selection for combined reports.
 *
 * WHY FILTERING IS NOT DECORATION HERE
 *
 * This console has twice proved it can bury a real finding under its own
 * output: one empty package database opened eight high-severity incidents on
 * a clean host, and one composer install opened twenty-eight more. The three
 * genuinely hostile files on the same page were the ones at the top, and
 * they were the hardest to see. Narrowing by host, by severity and above all
 * by signal code is how an operator separates "what is wrong" from "which
 * rule is misbehaving" — and both questions get asked in the same minute.
 */
export function Incidents() {
  const live = useLive();

  const [tab, setTab] = useState("open");
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState<string[]>([]);
  const [server, setServer] = useState("");
  const [signal, setSignal] = useState("");
  const [q, setQ] = useState("");
  const [appliedQ, setAppliedQ] = useState("");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [audience, setAudience] = useState("engineer");

  const { data: servers } = useApi<Server[]>("/servers");
  const { data: signals } = useApi<{ signals: { code: string; count: number }[] }>(
    "/incident-signals", [live.incidents_at]
  );

  const params = new URLSearchParams();
  params.set("bucket", tab);
  if (status) params.set("status", status);
  if (severity.length) params.set("severity", severity.join(","));
  if (server) params.set("server_id", server);
  if (signal) params.set("signal", signal);
  if (appliedQ) params.set("q", appliedQ);

  const { data, error, loading, reload } = useApi<{
    incidents: Incident[]; total: number; truncated: boolean;
  }>(`/incidents?${params}`, [
    live.incidents_at, live.open_incidents,
    tab, status, severity.join(","), server, signal, appliedQ,
  ]);

  const incidents = data?.incidents ?? [];
  const filtered = !!(severity.length || server || signal || appliedQ || status);

  function toggleSeverity(s: string) {
    setSeverity((cur) =>
      cur.includes(s) ? cur.filter((x) => x !== s) : [...cur, s]
    );
  }

  function toggle(id: string) {
    setSelected((cur) => {
      const next = new Set(cur);
      next.has(id) ? next.delete(id) : next.add(id);
      return next;
    });
  }

  // Only ids still present in the current view. Selecting three, then
  // filtering them away, then hitting merge should not quietly produce a
  // report about incidents the operator can no longer see.
  const visible = new Set(incidents.map((i) => i.id));
  const live_selection = [...selected].filter((id) => visible.has(id));
  const allShown = incidents.length > 0 && live_selection.length === incidents.length;

  function openMerged(extra: Record<string, string>) {
    const p = new URLSearchParams({ audience, ...extra });
    // A new tab, not a fetch: the document is served under its own
    // script-free CSP and is meant to be printed. Rendering it inside the
    // app would put attacker-authored HTML in the dashboard's own origin.
    window.open(`/api/v1/reports/merged?${p}`, "_blank", "noopener");
  }

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Incidents</h2>
          <p>Scored by rules. No model has looked at these.</p>
        </div>
        <button onClick={reload}>Refresh</button>
      </div>

      <div className="tabs">
        {TABS.map((t) => (
          <button
            key={t.key}
            className={tab === t.key ? "tab active" : "tab"}
            onClick={() => setTab(t.key)}
            title={t.hint}
          >
            {t.label}
          </button>
        ))}
      </div>

      <form
        className="filters"
        onSubmit={(e) => { e.preventDefault(); setAppliedQ(q.trim()); }}
      >
        <div>
          <label>Disposition</label>
          <select value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">Any</option>
            <option value="examined">Examined</option>
            <option value="resolved">Resolved</option>
            <option value="benign">Benign</option>
            <option value="false_positive">False positive</option>
          </select>
        </div>
        <div>
          <label>Server</label>
          <select value={server} onChange={(e) => setServer(e.target.value)}>
            <option value="">All servers</option>
            {(servers || []).map((s) => (
              <option key={s.id} value={s.id}>{s.hostname}</option>
            ))}
          </select>
        </div>
        <div style={{ minWidth: 230 }}>
          <label>Signal</label>
          <select value={signal} onChange={(e) => setSignal(e.target.value)}>
            <option value="">Any signal</option>
            {(signals?.signals || []).map((s) => (
              <option key={s.code} value={s.code}>
                {s.code} ({s.count})
              </option>
            ))}
          </select>
        </div>
        <div style={{ minWidth: 200 }}>
          <label>Search</label>
          <input
            value={q}
            placeholder="title or hostname"
            onChange={(e) => setQ(e.target.value)}
          />
        </div>
        <button type="submit">Search</button>
        {filtered && (
          <button
            type="button"
            className="ghost"
            onClick={() => {
              setStatus(""); setSeverity([]); setServer("");
              setSignal(""); setQ(""); setAppliedQ("");
            }}
          >
            Clear
          </button>
        )}
      </form>

      <div className="row" style={{ gap: 6, flexWrap: "wrap", marginBottom: 14 }}>
        {SEVERITIES.map((s) => {
          const on = severity.includes(s);
          return (
            <button
              key={s}
              type="button"
              className={on ? "" : "ghost"}
              style={{ fontSize: 12, padding: "3px 10px" }}
              onClick={() => toggleSeverity(s)}
            >
              {s}
            </button>
          );
        })}
      </div>

      {loading ? <Loading /> : error ? <ErrorBox error={error} /> : !incidents.length ? (
        <div className="empty">
          <h3>{filtered ? "Nothing matches these filters" : "Nothing scored above the threshold"}</h3>
          <p>
            {filtered
              ? "Widen the filters, or clear them to see everything that is open."
              : "Triage is running. Either your servers are quiet, or they are still in the observation window where nothing is scored at all."}
          </p>
        </div>
      ) : (
        <>
          {data?.truncated && (
            <div className="notice">
              <strong>Showing the first {incidents.length}</strong>
              <div className="dim" style={{ marginTop: 4 }}>
                There are more than this. Narrow the filters rather than
                scrolling — a list this long is how the one that matters gets
                missed.
              </div>
            </div>
          )}

          <div className={live_selection.length ? "card mt actionbar stuck" : "card mt actionbar"}>
            <div className="row" style={{ gap: 10, flexWrap: "wrap", alignItems: "center" }}>
              <div style={{ flex: 1, minWidth: 220 }}>
                <div className="label">Combined report</div>
                <div className="dim" style={{ fontSize: 12.5, marginTop: 3 }}>
                  {live_selection.length
                    ? `${live_selection.length} selected \u00b7 one document, each incident on its own page. Print it to PDF from the browser.`
                    : "Tick the boxes below to bundle incidents into one document, or pick a server above and export all of them."}
                </div>
              </div>
              <select value={audience} onChange={(e) => setAudience(e.target.value)}>
                <option value="engineer">Engineer</option>
                <option value="client">Client</option>
              </select>
              <button
                disabled={!live_selection.length}
                title={live_selection.length ? "" : "Tick some incidents first"}
                onClick={() => openMerged({ ids: live_selection.join(",") })}
              >
                Report on {live_selection.length || "\u2026"} selected
              </button>
              <button
                className="ghost"
                disabled={!server}
                title={server ? "" : "Pick a server above first"}
                onClick={() =>
                  openMerged({
                    server_id: server,
                    ...(status ? { status } : {}),
                    ...(severity.length ? { severity: severity.join(",") } : {}),
                  })
                }
              >
                Report on this whole server
              </button>
              {live_selection.length > 0 && (
                <button className="ghost" onClick={() => setSelected(new Set())}>
                  Clear
                </button>
              )}
            </div>
          </div>

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th style={{ width: 30 }}>
                    <input
                      type="checkbox"
                      checked={allShown}
                      aria-label="Select all shown"
                      onChange={() =>
                        setSelected(allShown ? new Set() : new Set(visible))
                      }
                    />
                  </th>
                  <th style={{ width: 96 }}>State</th>
                  <th style={{ width: 60 }} className="right">Score</th>
                  <th>What</th>
                  <th style={{ width: 110 }}>Host</th>
                  <th style={{ width: 200 }}>Top signals</th>
                  <th style={{ width: 100 }}>Last seen</th>
                </tr>
              </thead>
              <tbody>
                {incidents.map((i) => (
                  <tr
                    key={i.id}
                    style={{ cursor: "pointer" }}
                    onClick={() => navigate(`/incidents/${i.id}`)}
                  >
                    <td onClick={(e) => e.stopPropagation()}>
                      <input
                        type="checkbox"
                        checked={selected.has(i.id)}
                        aria-label={`Select ${i.title}`}
                        onChange={() => toggle(i.id)}
                      />
                    </td>
                    <td><StatusCell incident={i} /></td>
                    <td className={`right mono ${i.closed_at || i.examined_at ? "faint" : ""}`}>
                      {i.score}
                    </td>
                    <td>
                      <div style={{ fontWeight: 500 }}>{i.title}</div>
                      {i.kb_entry_id && (
                        <span className="pill ok" style={{ marginTop: 3 }}>
                          written up
                        </span>
                      )}
                    </td>
                    <td className="dim">
                      {i.hostname}
                      {i.trust === "untrusted" && (
                        <span className="pill bad" style={{ marginLeft: 6 }}>untrusted</span>
                      )}
                    </td>
                    <td className="faint mono" style={{ fontSize: 11 }}>
                      {(i.reasons || []).slice(0, 3).map((r) => r.code).join(", ")}
                    </td>
                    <td className="dim"><Since iso={i.last_seen_at || i.opened_at} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

        </>
      )}
    </>
  );
}

interface Detail extends Incident {
  analysis: null;
  analysis_note: string;
  events: {
    id: number;
    event_type: string;
    observed_at: string;
    subject: string;
    payload: Record<string, any>;
  }[];
}

/**
 * The investigations this incident is part of.
 *
 * The reason a case is worth keeping. Somebody opening one of its nine
 * incidents a month later is told, here, that it was never a lone event --
 * and given the link to what was already worked out. Without this the case
 * object exists and nobody reading an incident ever finds it.
 *
 * Silent when there are none, and silent on an error: this is context, and a
 * red box about cases on top of an incident somebody is trying to read is
 * worse than its absence.
 */
function PartOfCases({ incidentId }: { incidentId: string }) {
  const { data, error } = useApi<{
    cases: {
      id: string;
      title: string;
      status: string;
      severity: string;
      rationale: string | null;
      incident_count: number;
    }[];
  }>(`/incidents/${incidentId}/cases`, [incidentId]);

  if (error || !data?.cases?.length) return null;

  return (
    <div className="card mt">
      <div className="label" style={{ marginBottom: 10 }}>
        Part of {data.cases.length === 1 ? "an investigation" : "investigations"}
      </div>
      {data.cases.map((c) => (
        <div key={c.id} className="notice" style={{ marginBottom: 8 }}>
          <div className="row" style={{ gap: 10, flexWrap: "wrap" }}>
            <a
              href={`/cases/${c.id}`}
              onClick={(e) => {
                e.preventDefault();
                navigate(`/cases/${c.id}`);
              }}
            >
              <strong>{c.title}</strong>
            </a>
            <SeverityPill severity={c.severity} />
            <span className="pill neutral">{c.status}</span>
            <span className="spacer" />
            <span className="faint" style={{ fontSize: 12 }}>
              {c.incident_count} incident{c.incident_count === 1 ? "" : "s"}
            </span>
          </div>
          {c.rationale && (
            <div className="dim" style={{ marginTop: 4, fontSize: 12 }}>
              Attached because: {c.rationale}
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

export function IncidentDetail({ id }: { id: string }) {
  const live = useLive();
  const [preset, setPreset] = useState<{ status: string; note: string } | null>(null);
  const { data, error, loading, reload } = useApi<Detail>(
    `/incidents/${id}`, [live.incidents_at]
  );

  if (loading) return <Loading />;
  if (error) return <ErrorBox error={error} />;
  if (!data) return null;

  return (
    <>
      <div className="page-head">
        <div>
          <a href="/incidents" onClick={(e) => { e.preventDefault(); navigate("/incidents"); }}>
            ← Incidents
          </a>
          <h2 style={{ marginTop: 6 }}>{data.title}</h2>
          <p>
            {data.hostname} · opened <Since iso={data.opened_at} />
          </p>
        </div>
        <div className="row">
          <SeverityPill severity={data.severity} />
          <span className="pill neutral">score {data.score}</span>
          <PromoteButton incident={data} onChanged={reload} />
          <DispositionControls
            incident={data}
            onChanged={reload}
            preset={preset}
            onPresetConsumed={() => setPreset(null)}
          />
        </div>
      </div>

      {(data.closed_at || data.examined_at) && (
        <div className="notice">
          <strong>
            {data.status === "false_positive" ? "Closed as a false positive"
             : data.status === "benign" ? "Closed as benign — authorised activity"
             : data.status === "examined" ? "Examined — real, understood, on the record"
             : "Resolved"}
          </strong>
          <div className="dim" style={{ marginTop: 4 }}>
            {data.resolution_note || "No note was recorded."}
          </div>
        </div>
      )}

      {data.trust === "untrusted" && (
        <div className="notice bad">
          <strong>Evidence from an untrusted server</strong>
          <div className="dim" style={{ marginTop: 4 }}>
            An attacker with root on this host can fabricate everything below.
            Treat it as testimony from a suspect.
          </div>
        </div>
      )}

      <div className="card" style={{ marginBottom: 18 }}>
        <div className="label" style={{ marginBottom: 12 }}>
          Why this scored {data.score}
        </div>
        <table>
          <tbody>
            {(data.reasons || []).map((r) => (
              <tr key={r.code}>
                <td className="right mono" style={{ width: 50, color: "var(--warn)" }}>
                  +{r.weight}
                </td>
                <td className="mono" style={{ width: 230 }}>{r.code}</td>
                <td className="dim">{r.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="faint" style={{ fontSize: 12, marginTop: 12, marginBottom: 0 }}>
          Every score here is explainable: these are deterministic rules, not a
          model. Thresholds are 25 medium, 50 high, 80 critical.
        </p>
      </div>

      <AttackMap incidentId={id} />

      <AnalysisPanel
        incidentId={id}
        onUseDisposition={(status, note) => {
          setPreset({ status, note });
          // The control lives up in the page head; scrolling there is the
          // difference between "nothing happened" and "the form is ready".
          window.scrollTo({ top: 0, behavior: "smooth" });
        }}
      />

      <ActionsPanel incidentId={id} serverId={data.server_id} />

      <FindingsPanel incidentId={id} serverId={data.server_id} />

      <ReportPanel incidentId={id} />

      <PromoteToKnowledge incidentId={id} />

      <PartOfCases incidentId={id} />

      <div className="card mt">
        <div className="label" style={{ marginBottom: 10 }}>
          Evidence ({data.events.length} events)
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th style={{ width: 110 }}>When</th>
                <th style={{ width: 150 }}>Type</th>
                <th>Subject</th>
              </tr>
            </thead>
            <tbody>
              {data.events.map((e) => (
                <tr key={e.id}>
                  <td className="dim"><Since iso={e.observed_at} /></td>
                  <td><EventPill type={e.event_type} /></td>
                  <td>
                    <div className="mono trunc" title={e.subject}>
                      {e.subject}
                    </div>
                    {/* The whole point of evidence is the next question it
                        raises: where else has this address been, what else
                        ran this binary. Those were strings on this page
                        until the entity layer existed. */}
                    <PayloadEntities payload={e.payload} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}
