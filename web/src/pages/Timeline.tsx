import { useEffect, useState } from "react";
import { Server, api, navigate, useApi, useSearch } from "../api";
import {
  ErrorBox,
  EventPill,
  Loading,
  SeverityPill,
} from "../components/bits";

/**
 * The fleet, in order.
 *
 * An intrusion happens on an estate, not on a server. This is the merge of
 * seven sources into one stream: agent observations, incidents opening, being
 * examined and closing, containment jobs going out and coming back, actions a
 * person recorded by hand, and hosts joining the fleet.
 *
 * The thing to keep in mind reading this file is that machine observations and
 * human acts are visually distinct on purpose. During a review, "the process
 * reappeared" means one thing before the kill job and something else after
 * it, and that distinction is the reason the response belongs on the same
 * stream as the telemetry rather than in its own panel.
 */

interface Entry {
  at: string;
  kind: string;
  id: string;
  server_id: string | null;
  hostname: string | null;
  display_name: string | null;
  incident_id: string | null;
  title: string;
  detail: string | null;
  severity: string | null;
  subkind: string | null;
  event_type: string | null;
  payload: any;
}

interface Page {
  entries: Entry[];
  next: { before_at: string; before_kind: string; before_id: string } | null;
  window: { since: string | null; until: string } | null;
}

const KINDS: { id: string; label: string; human?: boolean }[] = [
  { id: "event", label: "Observations" },
  { id: "incident_opened", label: "Incidents opened" },
  { id: "incident_examined", label: "Examined", human: true },
  { id: "incident_closed", label: "Closed", human: true },
  { id: "action_dispatched", label: "Actions sent", human: true },
  { id: "action_finished", label: "Actions returned" },
  { id: "analyst_action", label: "Recorded by hand", human: true },
  { id: "case_note", label: "Case notes", human: true },
  { id: "server_enrolled", label: "Hosts joined" },
];

const HUMAN = new Set(KINDS.filter((k) => k.human).map((k) => k.id));

const KIND_LABEL: Record<string, string> = Object.fromEntries(
  KINDS.map((k) => [k.id, k.label])
);

const KIND_PILL: Record<string, string> = {
  incident_opened: "bad",
  incident_examined: "info",
  incident_closed: "ok",
  action_dispatched: "warn",
  action_finished: "neutral",
  analyst_action: "info",
  case_note: "info",
  server_enrolled: "neutral",
};

const WINDOWS: { label: string; hours: number | null }[] = [
  { label: "1 hour", hours: 1 },
  { label: "24 hours", hours: 24 },
  { label: "7 days", hours: 24 * 7 },
  { label: "30 days", hours: 24 * 30 },
  { label: "90 days", hours: 24 * 90 },
];

function KindPill({ kind }: { kind: string }) {
  return (
    <span className={`pill ${KIND_PILL[kind] || "neutral"}`}>
      {KIND_LABEL[kind] || kind}
    </span>
  );
}

function Row({ e }: { e: Entry }) {
  const when = new Date(e.at);
  return (
    <div className={`tl-row ${HUMAN.has(e.kind) ? "human" : ""}`}>
      <div className="tl-when" title={e.at}>
        {when.toLocaleDateString()} {when.toLocaleTimeString()}
      </div>
      <div className="tl-kind">
        {e.kind === "event" && e.event_type ? (
          <EventPill type={e.event_type} />
        ) : (
          <KindPill kind={e.kind} />
        )}
      </div>
      <div className="tl-host" title={e.hostname || "no host"}>
        {e.hostname || <span className="faint">—</span>}
      </div>
      <div className="tl-body">
        {e.incident_id ? (
          <a
            href={`/incidents/${e.incident_id}`}
            onClick={(ev) => {
              ev.preventDefault();
              navigate(`/incidents/${e.incident_id}`);
            }}
          >
            {e.title}
          </a>
        ) : (
          <span className="mono">{e.title}</span>
        )}
        {e.severity && (
          <span style={{ marginLeft: 8 }}>
            <SeverityPill severity={e.severity} />
          </span>
        )}
        {e.subkind && (
          <span className="pill neutral" style={{ marginLeft: 6 }}>
            {e.subkind}
          </span>
        )}
        {e.detail && (
          <div className="dim" style={{ fontSize: 12, marginTop: 2 }}>
            {e.detail}
          </div>
        )}
      </div>
    </div>
  );
}

export function Timeline() {
  const params = useSearch();
  const entityType = params.get("entity_type");
  const value = params.get("value");
  const caseId = params.get("case_id");
  const pinned = !!(entityType && value) || !!caseId;

  const { data: servers } = useApi<Server[]>("/servers");

  // A pinned subject -- a value or a case -- defaults to its whole history,
  // because the point of asking about one is what happened to it, not what
  // happened this week. An unpinned stream has to have a window or it is a
  // sort over every event ever collected.
  const [hours, setHours] = useState<number | null>(pinned ? null : 24);
  const [server, setServer] = useState("");
  const [kinds, setKinds] = useState<string[]>([]);

  const [pages, setPages] = useState<Page[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<any>(null);
  const [more, setMore] = useState(false);

  function build(cursor: Page["next"] | null) {
    const qs = new URLSearchParams();
    if (entityType && value) {
      qs.set("entity_type", entityType);
      qs.set("value", value);
    }
    if (caseId) qs.set("case_id", caseId);
    if (hours !== null) {
      qs.set("since", new Date(Date.now() - hours * 3600_000).toISOString());
    }
    if (server) qs.set("server_id", server);
    for (const k of kinds) qs.append("kinds", k);
    if (cursor) {
      qs.set("before_at", cursor.before_at);
      qs.set("before_kind", cursor.before_kind);
      qs.set("before_id", cursor.before_id);
    }
    return `/timeline?${qs}`;
  }

  useEffect(() => {
    setLoading(true);
    setError(null);
    api<Page>(build(null))
      .then((p) => setPages([p]))
      .catch((e) => setError(e))
      .finally(() => setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [entityType, value, caseId, hours, server, kinds.join(",")]);

  async function loadMore() {
    const last = pages[pages.length - 1];
    if (!last?.next) return;
    setMore(true);
    try {
      // The cursor is the whole sort key, not an offset: one collection lands
      // dozens of events sharing a timestamp, and an offset repeats and skips
      // rows across that boundary while every page still looks right.
      const p = await api<Page>(build(last.next));
      setPages((prev) => [...prev, p]);
    } catch (e) {
      setError(e);
    } finally {
      setMore(false);
    }
  }

  function toggle(k: string) {
    setKinds((prev) =>
      prev.includes(k) ? prev.filter((x) => x !== k) : [...prev, k]
    );
  }

  const entries = pages.flatMap((p) => p.entries);
  const next = pages[pages.length - 1]?.next || null;

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Timeline</h2>
          <p>
            {entityType && value
              ? "Everything that happened around one value, across the fleet."
              : caseId
              ? "One investigation, in order, including the response."
              : "Every host and every response, merged into one order."}
          </p>
        </div>
      </div>

      {entityType && value && (
        <div className="notice" style={{ marginBottom: 14 }}>
          <div className="row" style={{ gap: 10, flexWrap: "wrap" }}>
            <div>
              Narrowed to{" "}
              <span className="pill neutral">{entityType}</span>{" "}
              <code className="mono" style={{ wordBreak: "break-all" }}>
                {value}
              </code>
            </div>
            <span className="spacer" />
            <button
              onClick={() =>
                navigate(
                  `/investigate?entity_type=${entityType}&value=${encodeURIComponent(value)}`
                )
              }
            >
              Back to the value
            </button>
            <button onClick={() => navigate("/timeline")}>
              Clear
            </button>
          </div>
          <div className="dim" style={{ marginTop: 6, fontSize: 12 }}>
            Incidents, containment jobs and recorded actions are included when
            they belong to an incident that carries this value. Host
            enrolments are left out — a machine joining the fleet is not part
            of any value's story.
          </div>
        </div>
      )}

      {caseId && (
        <div className="notice" style={{ marginBottom: 14 }}>
          <div className="row">
            <div>Narrowed to one case.</div>
            <span className="spacer" />
            <button onClick={() => navigate(`/cases/${caseId}`)}>
              Back to the case
            </button>
          </div>
          <div className="dim" style={{ marginTop: 6, fontSize: 12 }}>
            The case's incidents, their events, and any event matching a value
            the case has pinned — including on hosts that have no incident
            yet.
          </div>
        </div>
      )}

      <div className="filters">
        <div className="row filter-line" style={{ gap: 8, flexWrap: "wrap" }}>
          <span className="faint" style={{ fontSize: 11 }}>WINDOW</span>
          {WINDOWS.map((w) => (
            <button
              key={w.label}
              className={hours === w.hours ? "active" : ""}
              onClick={() => setHours(w.hours)}
            >
              {w.label}
            </button>
          ))}
          {pinned && (
            <button
              className={hours === null ? "active" : ""}
              onClick={() => setHours(null)}
              title="The whole history of this subject"
            >
              all time
            </button>
          )}
          <span className="spacer" />
          <select value={server} onChange={(e) => setServer(e.target.value)}>
            <option value="">every host</option>
            {(servers || []).map((s) => (
              <option key={s.id} value={s.id}>{s.hostname}</option>
            ))}
          </select>
        </div>

        <div className="row filter-line" style={{ gap: 8, marginTop: 10, flexWrap: "wrap" }}>
          <span className="faint" style={{ fontSize: 11 }}>SHOW</span>
          {KINDS.filter((k) => k.id !== "case_note" || caseId).map((k) => (
            <button
              key={k.id}
              className={
                kinds.length === 0 || kinds.includes(k.id) ? "active" : ""
              }
              onClick={() => toggle(k.id)}
            >
              {k.label}
            </button>
          ))}
          {kinds.length > 0 && (
            <button onClick={() => setKinds([])}>everything</button>
          )}
        </div>
      </div>

      {error && <ErrorBox error={error} />}
      {loading && <Loading />}

      {!loading && !error && (
        <div className="card">
          {entries.length ? (
            <>
              {entries.map((e) => (
                <Row key={`${e.kind}-${e.id}-${e.at}`} e={e} />
              ))}
              <div className="row" style={{ marginTop: 12 }}>
                <span className="faint" style={{ fontSize: 12 }}>
                  {entries.length} entries
                  {pages[0]?.window?.since
                    ? ""
                    : " · the whole history of this subject"}
                </span>
                <span className="spacer" />
                {next && (
                  <button onClick={loadMore} disabled={more}>
                    {more ? "Loading…" : "Load older"}
                  </button>
                )}
              </div>
            </>
          ) : (
            <div className="empty">
              <p>Nothing in this window.</p>
              <p className="dim" style={{ fontSize: 12 }}>
                {hours === null
                  ? "Nothing at all for this subject, on any host you can read."
                  : "Try a longer window, or turn more kinds on."}
              </p>
            </div>
          )}
        </div>
      )}
    </>
  );
}
