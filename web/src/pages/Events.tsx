import { Fragment, useState } from "react";
import { EventRow, Server, num, useApi } from "../api";
import {
  ErrorBox,
  EventPill,
  Loading,
  PayloadEntities,
  Since,
} from "../components/bits";

interface EventsResponse {
  events: EventRow[];
  next_before_id: number | null;
}

/**
 * Renders attacker-authored text.
 *
 * Every string here originated on a monitored server, and a monitored server
 * may be owned. React escapes text children, so this is safe as written. The
 * rule for this file: never dangerouslySetInnerHTML, never build HTML from a
 * payload value, never pass one to a URL without encoding.
 */
function PayloadView({ payload }: { payload: Record<string, any> }) {
  const notable: [string, any][] = [];
  const rest: [string, any][] = [];

  for (const [k, v] of Object.entries(payload)) {
    if (v === null || v === false || v === "" || k === "event_type") continue;
    if (
      k === "exe_deleted" ||
      k === "under_webroot" ||
      k === "cwd_under_webroot" ||
      (k === "identical_siblings" && v > 3)
    ) {
      notable.push([k, v]);
    } else {
      rest.push([k, v]);
    }
  }

  return (
    <div>
      {/* The pivotable values first, as links. Everything below them is the
          same payload as text; this is the part somebody acts on. */}
      <PayloadEntities payload={payload} />
      {notable.length > 0 && (
        <div className="row" style={{ flexWrap: "wrap", marginBottom: 8 }}>
          {notable.map(([k, v]) => (
            <span key={k} className="pill bad">
              {k}: {String(v)}
            </span>
          ))}
        </div>
      )}
      <pre className="payload">
        {rest.map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : v}`).join("\n")}
      </pre>
    </div>
  );
}

export function Events({ serverId }: { serverId?: string }) {
  const [type, setType] = useState("");
  const [q, setQ] = useState("");
  const [applied, setApplied] = useState({ type: "", q: "" });
  const [expanded, setExpanded] = useState<number | null>(null);

  const { data: servers } = useApi<Server[]>("/servers");
  const { data: types } = useApi<{ event_type: string; count: number }[]>(
    serverId ? `/event-types?server_id=${encodeURIComponent(serverId)}` : "/event-types"
  );
  const [pickedServer, setPickedServer] = useState("");
  // When embedded in a server page the prop is authoritative; the dropdown
  // that would otherwise control this is not rendered there.
  const server = serverId ?? pickedServer;

  // A type selected on one server may not exist on another. Drop it rather
  // than querying for something the dropdown should not have offered.
  const validTypes = new Set((types || []).map((t) => t.event_type));
  const effectiveType =
    applied.type && validTypes.size && !validTypes.has(applied.type) ? "" : applied.type;

  const params = new URLSearchParams();
  if (server) params.set("server_id", server);
  if (effectiveType) params.set("event_type", effectiveType);
  if (applied.q) params.set("q", applied.q);
  params.set("limit", "100");

  const { data, error, loading, reload } = useApi<EventsResponse>(
    `/events?${params}`,
    [server, effectiveType, applied.q]
  );

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Events</h2>
          <p>Raw agent telemetry. Nothing is scoring these yet.</p>
        </div>
        <button onClick={reload}>Refresh</button>
      </div>

      <div className="filters">
        {!serverId && (
          <div>
            <label>Server</label>
            <select value={pickedServer} onChange={(e) => setPickedServer(e.target.value)}>
              <option value="">All servers</option>
              {servers?.map((s) => (
                <option key={s.id} value={s.id}>{s.hostname}</option>
              ))}
            </select>
          </div>
        )}
        <div>
          <label>Type</label>
          <select
            value={type}
            onChange={(e) => {
              setType(e.target.value);
              setApplied((a) => ({ ...a, type: e.target.value }));
            }}
          >
            <option value="">All types</option>
            {types?.map((t) => (
              <option key={t.event_type} value={t.event_type}>
                {t.event_type} ({t.count})
              </option>
            ))}
          </select>
        </div>
        <div style={{ flex: 1, minWidth: 220 }}>
          <label>Search subject and payload</label>
          <input
            value={q}
            placeholder="zsvc, wp-content, exe_deleted…"
            onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && setApplied((a) => ({ ...a, q }))}
          />
        </div>
        <button onClick={() => setApplied({ type, q })}>Search</button>
      </div>

      {error && <ErrorBox error={error} />}
      {loading && <Loading />}

      {!loading && !error && (
        !data?.events.length ? (
          <div className="empty">
            <h3>No matching events</h3>
            <p>Either nothing matches, or the agent has not reported since enrolment.</p>
          </div>
        ) : (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th style={{ width: 130 }}>When</th>
                    <th style={{ width: 110 }}>Host</th>
                    <th style={{ width: 150 }}>Type</th>
                    <th>Subject</th>
                  </tr>
                </thead>
                <tbody>
                  {data.events.map((e) => (
                    <Fragment key={e.id}>
                      <tr
                        style={{ cursor: "pointer" }}
                        onClick={() => setExpanded(expanded === e.id ? null : e.id)}
                      >
                        <td className="dim"><Since iso={e.observed_at} /></td>
                        <td className="dim">{e.hostname}</td>
                        <td><EventPill type={e.event_type} /></td>
                        <td>
                          <div className="mono trunc" title={e.subject}>{e.subject}</div>
                        </td>
                      </tr>
                      {expanded === e.id && (
                        <tr>
                          <td colSpan={4} style={{ background: "var(--bg)" }}>
                            <PayloadView payload={e.payload} />
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="faint" style={{ fontSize: 12, marginTop: 10 }}>
              Showing {num(data.events.length)} events. Click a row for the full payload.
            </p>
          </>
        )
      )}
    </>
  );
}
