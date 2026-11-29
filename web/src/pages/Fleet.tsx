import { Server, navigate, num, useApi, useLive } from "../api";
import { ErrorBox, Loading, Since, StatusPill, TrustPill } from "../components/bits";

interface Stats {
  servers: number;
  events_24h: number;
  events_total: number;
  silent: number;
  by_status: Record<string, number>;
}

export function Fleet() {
  const live = useLive();
  const { data: stats } = useApi<Stats>(
    "/stats", [live.servers_at, live.open_incidents]
  );
  const { data: servers, error, loading, reload } = useApi<Server[]>(
    "/servers", [live.servers_at]
  );
  const { data: inc } = useApi<{ incidents: { severity: string }[] }>(
    "/incidents?status=open", [live.incidents_at, live.open_incidents]
  );

  if (loading) return <Loading />;
  if (error) return <ErrorBox error={error} />;

  const silent = servers?.filter((s) => s.silent) ?? [];

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Fleet</h2>
          <p>Servers reporting to this control plane.</p>
        </div>
        <button onClick={reload}>Refresh</button>
      </div>

      <div className="grid c4" style={{ marginBottom: 18 }}>
        <div className="card stat">
          <div className="label">Servers</div>
          <div className="value">{stats?.servers ?? "–"}</div>
        </div>
        <div className="card stat">
          <div className="label">Events (24h)</div>
          <div className="value">{stats ? num(stats.events_24h) : "–"}</div>
          <div className="sub">{stats ? `${num(stats.events_total)} total` : ""}</div>
        </div>
        <div className="card stat">
          <div className="label">Silent agents</div>
          <div className="value" style={{ color: silent.length ? "var(--bad)" : undefined }}>
            {stats?.silent ?? "–"}
          </div>
          <div className="sub">no check-in in 30 min</div>
        </div>
        <div className="card stat">
          <div className="label">Open incidents</div>
          <div
            className="value"
            style={{
              color: inc?.incidents.some((i) =>
                i.severity === "critical" || i.severity === "high")
                ? "var(--bad)" : undefined,
            }}
          >
            {inc ? inc.incidents.length : "–"}
          </div>
          <div className="sub">
            {inc
              ? `${inc.incidents.filter((i) => i.severity === "critical").length} critical`
              : ""}
          </div>
        </div>
      </div>

      {/* An agent that stops reporting is a finding, not an absence. Killing
          the agent is the first thing an attacker does once they notice it. */}
      {silent.length > 0 && (
        <div className="notice bad">
          <strong>
            {silent.length} agent{silent.length > 1 ? "s have" : " has"} stopped reporting
          </strong>
          <div className="dim" style={{ marginTop: 4 }}>
            {silent.map((s) => s.hostname).join(", ")}. Silence is not the same as
            clean: an agent that has been killed looks exactly like this.
          </div>
        </div>
      )}

      {!servers?.length ? (
        <div className="empty">
          <h3>No servers enrolled</h3>
          <p>
            Mint an enrolment token, then run <code>install.sh</code> on the machine
            you want to watch.
          </p>
        </div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Host</th>
                <th>OS</th>
                <th>Status</th>
                <th>Trust</th>
                <th>Agent</th>
                <th className="right">Events</th>
                <th>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {servers.map((s) => (
                <tr
                  key={s.id}
                  style={{ cursor: "pointer" }}
                  onClick={() => navigate(`/servers/${s.id}`)}
                >
                  <td>
                    <div style={{ fontWeight: 500 }}>{s.hostname}</div>
                    <div className="faint mono" style={{ fontSize: 11 }}>
                      {s.id.slice(0, 8)}
                    </div>
                  </td>
                  <td className="dim">{s.os_version || s.os_family}</td>
                  <td><StatusPill status={s.status} /></td>
                  <td><TrustPill trust={s.trust} /></td>
                  <td className="dim mono">{s.agent_version || "–"}</td>
                  <td className="right mono">{num(s.event_count)}</td>
                  <td className={s.silent ? "" : "dim"}>
                    {s.silent && <span className="pill bad" style={{ marginRight: 6 }}>silent</span>}
                    <Since iso={s.last_seen_at} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
