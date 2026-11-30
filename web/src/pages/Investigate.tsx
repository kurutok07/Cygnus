import { useEffect, useRef, useState } from "react";
import { ApiError, api, navigate, num, useApi, useSearch } from "../api";
import {
  EntityLink,
  ErrorBox,
  EventPill,
  Hash,
  Loading,
  Since,
  SeverityPill,
  StatusPill,
  TrustPill,
} from "../components/bits";

/**
 * The page that reads the fleet sideways.
 *
 * With nothing selected it opens on indicators seen again -- values somebody
 * wrote down during an earlier investigation, found in events that are not
 * part of the incident they came from. That is first because it is the only
 * list in this console where an entry is never a false positive, and because
 * it is the question nobody could ask before: an IoC typed into an incident
 * was a line in a report and nothing more.
 *
 * With a value selected it shows that value everywhere the caller can see it.
 */

interface Match {
  entity_type: string;
  value: string;
  event_count: number;
  server_count: number;
  first_seen: string;
  last_seen: string;
}

interface Sighting {
  finding_id: string;
  incident_id: string;
  incident_title: string;
  incident_status: string;
  incident_opened_at: string;
  ioc_type: string;
  value: string;
  entity_type: string;
  title: string;
  author_label: string | null;
  event_count: number;
  server_count: number;
  hostnames: string[];
  first_seen: string;
  last_seen: string;
}

interface Pivot {
  entity_type: string;
  value: string;
  event_count: number;
  server_count: number;
  first_seen: string;
  last_seen: string;
  servers: {
    server_id: string;
    hostname: string;
    display_name: string | null;
    status: string;
    trust: string;
    event_count: number;
    first_seen: string;
    last_seen: string;
  }[];
  roles: { role: string; event_type: string; count: number }[];
  events: {
    id: number;
    server_id: string;
    hostname: string;
    event_type: string;
    observed_at: string;
    subject: string;
    payload: any;
    role: string;
  }[];
  incidents: {
    id: string;
    title: string;
    status: string;
    severity: string;
    hostname: string;
    opened_at: string;
    closed_at: string | null;
    examined_at: string | null;
  }[];
  recorded_indicators: {
    id: string;
    incident_id: string;
    incident_title: string;
    incident_status: string;
    hostname: string;
    ioc_type: string;
    title: string;
    detail: string | null;
    author_label: string | null;
    created_at: string;
  }[];
}

const TYPES = ["ip", "user", "sha256", "path", "port"] as const;

/** What the role a value appeared in actually means, in words. */
const ROLE_MEANING: Record<string, string> = {
  exe_path: "ran from here",
  exe_sha256: "this binary ran",
  path: "this file changed",
  sha256: "this file's contents",
  sha256_before: "contents before the change",
  sha256_after: "contents after the change",
  content_sha256: "the cron entry's contents",
  cwd: "a process sat here",
  file_path: "the schedule lives here",
  source_ip: "connected from here",
  username: "acted as this user",
  owner: "owns the schedule",
  local_port: "listening here",
};

// ---------------------------------------------------------------------------
// search
// ---------------------------------------------------------------------------

function SearchBar({ initial }: { initial: string }) {
  const [q, setQ] = useState(initial);
  const [type, setType] = useState<string>("");
  const [matches, setMatches] = useState<Match[] | null>(null);
  const [busy, setBusy] = useState(false);
  const timer = useRef<any>(null);

  useEffect(() => {
    if (timer.current) clearTimeout(timer.current);
    if (q.trim().length < 2) {
      setMatches(null);
      return;
    }
    // Debounced: the search is a trigram scan over every value in the fleet,
    // and firing it on each keystroke of a path is a lot of scans to throw
    // away.
    timer.current = setTimeout(() => {
      setBusy(true);
      const qs = new URLSearchParams({ q: q.trim() });
      if (type) qs.set("entity_type", type);
      api<{ matches: Match[] }>(`/entities?${qs}`)
        .then((r) => setMatches(r.matches))
        .catch(() => setMatches([]))
        .finally(() => setBusy(false));
    }, 250);
    return () => timer.current && clearTimeout(timer.current);
  }, [q, type]);

  return (
    <div className="card" style={{ marginBottom: 18 }}>
      <div className="row" style={{ gap: 10, flexWrap: "wrap" }}>
        <input
          style={{ flex: 1, minWidth: 260 }}
          value={q}
          placeholder="an address, a username, part of a path, a hash…"
          onChange={(e) => setQ(e.target.value)}
        />
        <select value={type} onChange={(e) => setType(e.target.value)}>
          <option value="">any kind</option>
          {TYPES.map((t) => (
            <option key={t} value={t}>{t}</option>
          ))}
        </select>
      </div>
      <div className="dim" style={{ marginTop: 6, fontSize: 12 }}>
        Matches on any part of a value, so the last six characters of a hash or
        the middle of a path is enough.
      </div>

      {busy && <div className="faint" style={{ marginTop: 10 }}>Searching…</div>}

      {matches && !busy && (
        matches.length ? (
          <div className="table-wrap" style={{ marginTop: 12 }}>
            <table>
              <thead>
                <tr>
                  <th>Kind</th><th>Value</th><th>Events</th>
                  <th>Hosts</th><th>Last seen</th>
                </tr>
              </thead>
              <tbody>
                {matches.map((m) => (
                  <tr key={`${m.entity_type}:${m.value}`}>
                    <td><span className="pill neutral">{m.entity_type}</span></td>
                    <td className="mono" style={{ wordBreak: "break-all" }}>
                      <EntityLink
                        type={m.entity_type as any}
                        value={m.value}
                      />
                    </td>
                    <td className="faint">{num(m.event_count)}</td>
                    <td className={m.server_count > 1 ? "" : "faint"}>
                      {m.server_count > 1
                        ? <strong>{m.server_count}</strong>
                        : m.server_count}
                    </td>
                    <td><Since iso={m.last_seen} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="empty" style={{ marginTop: 12 }}>
            <p>Nothing matches that.</p>
            <p className="dim" style={{ fontSize: 12 }}>
              Only values seen on servers you can read are searched.
            </p>
          </div>
        )
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// indicators seen again
// ---------------------------------------------------------------------------

function Sightings() {
  const { data, error, loading } =
    useApi<{ sightings: Sighting[] }>("/indicator-sightings");

  if (loading) return <Loading />;
  if (error) return <ErrorBox error={error} />;

  const rows = data?.sightings || [];

  return (
    <div className="card">
      <div className="row" style={{ marginBottom: 8 }}>
        <div className="label">Indicators seen again</div>
      </div>
      <div className="dim" style={{ marginBottom: 12, fontSize: 12 }}>
        Values recorded by hand during an earlier investigation, found in
        events that are <em>not</em> part of the incident they came from.
        Events already attached to that incident are excluded, or every
        indicator would report itself.
      </div>

      {rows.length ? (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Value</th><th>Recorded as</th><th>Seen on</th>
                <th>Events</th><th>Last seen</th><th>From</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((s) => (
                <tr key={s.finding_id + s.value}>
                  <td className="mono" style={{ wordBreak: "break-all" }}>
                    <EntityLink type={s.entity_type as any} value={s.value}>
                      {s.entity_type === "sha256"
                        ? s.value.slice(0, 16)
                        : s.value}
                    </EntityLink>
                  </td>
                  <td>
                    <div>{s.title}</div>
                    <div className="faint" style={{ fontSize: 11 }}>
                      {s.ioc_type}
                      {s.author_label ? ` · ${s.author_label}` : ""}
                    </div>
                  </td>
                  <td>
                    {s.hostnames.map((h) => (
                      <div key={h} className="mono" style={{ fontSize: 12 }}>
                        {h}
                      </div>
                    ))}
                  </td>
                  <td className="faint">{num(s.event_count)}</td>
                  <td><Since iso={s.last_seen} /></td>
                  <td>
                    <a
                      href={`/incidents/${s.incident_id}`}
                      onClick={(e) => {
                        e.preventDefault();
                        navigate(`/incidents/${s.incident_id}`);
                      }}
                    >
                      {s.incident_title}
                    </a>
                    <div className="faint" style={{ fontSize: 11 }}>
                      {s.incident_status}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="empty">
          <p>No recorded indicator has turned up again.</p>
          <p className="dim" style={{ fontSize: 12 }}>
            This list fills itself from the indicators you record on
            incidents. Nothing here is good news — it means none of them has
            reappeared outside the investigation it came from.
          </p>
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// the pivot
// ---------------------------------------------------------------------------

function PinToCase({ entityType, value }: { entityType: string; value: string }) {
  const { data } = useApi<{ cases: { id: string; title: string }[] }>("/cases");
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const cases = data?.cases || [];

  async function pin(caseId: string, title: string) {
    setBusy(true);
    setErr(null);
    try {
      await api(`/cases/${caseId}/entities`, {
        method: "POST",
        body: JSON.stringify({ entity_type: entityType, value }),
      });
      setDone(title);
      setOpen(false);
    } catch (e: any) {
      setErr(
        e instanceof ApiError && typeof e.body?.detail === "string"
          ? e.body.detail
          : "Could not pin it."
      );
    } finally {
      setBusy(false);
    }
  }

  if (done) {
    return <span className="pill ok">pinned to {done}</span>;
  }

  return (
    <>
      <button onClick={() => setOpen(!open)} disabled={busy}>
        Pin to a case
      </button>
      {err && <span className="pill bad" style={{ marginLeft: 8 }}>{err}</span>}
      {open && (
        <div className="notice" style={{ marginTop: 10 }}>
          {cases.length ? (
            <>
              <div className="dim" style={{ fontSize: 12, marginBottom: 8 }}>
                The case will watch for this value from now on, including on
                hosts that have no incident yet.
              </div>
              {cases.map((c) => (
                <div key={c.id} className="row" style={{ marginBottom: 6 }}>
                  <span>{c.title}</span>
                  <span className="spacer" />
                  <button onClick={() => pin(c.id, c.title)} disabled={busy}>
                    Pin here
                  </button>
                </div>
              ))}
            </>
          ) : (
            <div className="dim" style={{ fontSize: 12 }}>
              No cases yet. Open one from the Cases page and this value can be
              pinned to it.
            </div>
          )}
        </div>
      )}
    </>
  );
}

function PivotView({ entityType, value }: { entityType: string; value: string }) {
  const qs = new URLSearchParams({ entity_type: entityType, value });
  const { data, error, loading } = useApi<Pivot>(`/entity?${qs}`, [
    entityType,
    value,
  ]);

  if (loading) return <Loading />;
  if (error) {
    if ((error as ApiError).status === 404) {
      return (
        <div className="card">
          <div className="notice">
            <strong>Never seen.</strong>
            <div className="dim" style={{ marginTop: 4 }}>
              <code className="mono">{value}</code> does not appear in any
              event on a server you can read. That is a different answer from
              "seen, but nothing to say about it" — it has not been observed
              at all.
            </div>
          </div>
        </div>
      );
    }
    return <ErrorBox error={error} />;
  }
  if (!data) return null;

  const timelineHref =
    `/timeline?entity_type=${entityType}&value=${encodeURIComponent(value)}`;

  return (
    <>
      <div className="card" style={{ marginBottom: 18 }}>
        <div className="row" style={{ flexWrap: "wrap", gap: 10 }}>
          <div>
            <div className="faint" style={{ fontSize: 11 }}>
              {entityType.toUpperCase()}
            </div>
            <div
              className="mono"
              style={{ fontSize: 16, wordBreak: "break-all" }}
            >
              {value}
            </div>
          </div>
          <span className="spacer" />
          <div className="row" style={{ gap: 8 }}>
            <button
              onClick={() => navigate(timelineHref)}
              title="Everything that happened around this value, in order"
            >
              Open as a timeline
            </button>
            <PinToCase entityType={entityType} value={value} />
          </div>
        </div>

        <div className="row" style={{ marginTop: 14, gap: 24, flexWrap: "wrap" }}>
          <div>
            <div className="faint" style={{ fontSize: 11 }}>HOSTS</div>
            <div style={{ fontSize: 20 }}>
              {data.server_count > 1 ? (
                <strong>{data.server_count}</strong>
              ) : (
                data.server_count
              )}
            </div>
          </div>
          <div>
            <div className="faint" style={{ fontSize: 11 }}>EVENTS</div>
            <div style={{ fontSize: 20 }}>{num(data.event_count)}</div>
          </div>
          <div>
            <div className="faint" style={{ fontSize: 11 }}>FIRST SEEN</div>
            <div><Since iso={data.first_seen} /></div>
          </div>
          <div>
            <div className="faint" style={{ fontSize: 11 }}>LAST SEEN</div>
            <div><Since iso={data.last_seen} /></div>
          </div>
        </div>

        {data.server_count > 1 && (
          <div className="notice" style={{ marginTop: 14 }}>
            This value appears on <strong>{data.server_count} hosts</strong>.
            One thing on several machines is the shape an intrusion has and a
            per-host view cannot show.
          </div>
        )}
      </div>

      {/* What somebody already concluded about it, before anything else. */}
      {data.recorded_indicators.length > 0 && (
        <div className="card" style={{ marginBottom: 18 }}>
          <div className="label" style={{ marginBottom: 8 }}>
            Already recorded as an indicator
          </div>
          {data.recorded_indicators.map((i) => (
            <div key={i.id} className="notice bad" style={{ marginBottom: 8 }}>
              <strong>{i.title}</strong>
              {i.detail && (
                <div className="dim" style={{ marginTop: 4 }}>{i.detail}</div>
              )}
              <div className="faint" style={{ marginTop: 6, fontSize: 12 }}>
                filed as {i.ioc_type} on{" "}
                <a
                  href={`/incidents/${i.incident_id}`}
                  onClick={(e) => {
                    e.preventDefault();
                    navigate(`/incidents/${i.incident_id}`);
                  }}
                >
                  {i.incident_title}
                </a>
                {" "}({i.hostname})
                {i.author_label ? ` · ${i.author_label}` : ""}
              </div>
            </div>
          ))}
        </div>
      )}

      <div className="card" style={{ marginBottom: 18 }}>
        <div className="label" style={{ marginBottom: 8 }}>Where</div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Host</th><th>Status</th><th>Trust</th>
                <th>Events</th><th>First</th><th>Last</th>
              </tr>
            </thead>
            <tbody>
              {data.servers.map((s) => (
                <tr key={s.server_id}>
                  <td>
                    <a
                      href={`/servers/${s.server_id}`}
                      onClick={(e) => {
                        e.preventDefault();
                        navigate(`/servers/${s.server_id}`);
                      }}
                    >
                      {s.hostname}
                    </a>
                  </td>
                  <td><StatusPill status={s.status} /></td>
                  <td><TrustPill trust={s.trust} /></td>
                  <td className="faint">{num(s.event_count)}</td>
                  <td><Since iso={s.first_seen} /></td>
                  <td><Since iso={s.last_seen} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* The roles are the half that turns a string into a finding. */}
      <div className="card" style={{ marginBottom: 18 }}>
        <div className="label" style={{ marginBottom: 8 }}>How it appeared</div>
        <div className="dim" style={{ marginBottom: 10, fontSize: 12 }}>
          The same string means different things depending on which field it
          turned up in. A path that was executed and a path that was written
          to are not the same finding.
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>Meaning</th><th>Field</th><th>Event type</th><th>Count</th></tr>
            </thead>
            <tbody>
              {data.roles.map((r) => (
                <tr key={r.role + r.event_type}>
                  <td>{ROLE_MEANING[r.role] || r.role}</td>
                  <td className="mono faint">{r.role}</td>
                  <td><EventPill type={r.event_type} /></td>
                  <td className="faint">{num(r.count)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {data.incidents.length > 0 && (
        <div className="card" style={{ marginBottom: 18 }}>
          <div className="label" style={{ marginBottom: 8 }}>
            Incidents it appears in
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Incident</th><th>Host</th><th>Severity</th>
                  <th>Status</th><th>Opened</th>
                </tr>
              </thead>
              <tbody>
                {data.incidents.map((i) => (
                  <tr key={i.id}>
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
                    <td className="mono faint">{i.hostname}</td>
                    <td><SeverityPill severity={i.severity} /></td>
                    <td><span className="pill neutral">{i.status}</span></td>
                    <td><Since iso={i.opened_at} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="card">
        <div className="label" style={{ marginBottom: 8 }}>
          Most recent events ({data.events.length})
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>When</th><th>Host</th><th>Type</th>
                <th>As</th><th>Subject</th>
              </tr>
            </thead>
            <tbody>
              {data.events.map((e) => (
                <tr key={`${e.id}-${e.role}`}>
                  <td><Since iso={e.observed_at} /></td>
                  <td className="mono faint">{e.hostname}</td>
                  <td><EventPill type={e.event_type} /></td>
                  <td className="faint" style={{ fontSize: 11 }}>
                    {ROLE_MEANING[e.role] || e.role}
                  </td>
                  <td
                    className="mono"
                    style={{ wordBreak: "break-all", maxWidth: 420 }}
                  >
                    {e.subject}
                    {e.payload?.exe_sha256 &&
                      e.payload.exe_sha256 !== value && (
                        <div style={{ marginTop: 2 }}>
                          <Hash value={e.payload.exe_sha256} />
                        </div>
                      )}
                    {e.payload?.source_ip && e.payload.source_ip !== value && (
                      <div style={{ marginTop: 2 }}>
                        <EntityLink type="ip" value={e.payload.source_ip} />
                      </div>
                    )}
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

// ---------------------------------------------------------------------------

export function Investigate() {
  const params = useSearch();
  const entityType = params.get("entity_type");
  const value = params.get("value");

  return (
    <>
      {/* page-head is a flex row, so the title and strapline go in one child. */}
      <div className="page-head">
        <div>
          <h2>Investigate</h2>
          <p>
            One value, every host, all of time — rather than one host at a
            time.
          </p>
        </div>
      </div>

      <SearchBar initial={value || ""} />

      {entityType && value ? (
        <>
          <div style={{ marginBottom: 14 }}>
            <a
              href="/investigate"
              onClick={(e) => {
                e.preventDefault();
                navigate("/investigate");
              }}
            >
              ← back to indicators
            </a>
          </div>
          <PivotView entityType={entityType} value={value} />
        </>
      ) : (
        <Sightings />
      )}
    </>
  );
}
