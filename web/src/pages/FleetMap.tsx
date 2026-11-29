import { navigate, useApi, useLive } from "../api";
import { ErrorBox, Loading, Since } from "../components/bits";

/**
 * The fleet as a live board.
 *
 * WHAT THIS IS FOR, AND WHAT IT DELIBERATELY REFUSES TO DO
 *
 * A fleet view answers one question at a glance: where do I look first. The
 * failure mode of every such view is that it answers a different question —
 * where is something wrong — and treats silence as health. On this system
 * that would be a lie with a known cost: killing the agent is the first
 * thing an attacker does once they notice it, and a host that has stopped
 * reporting is the one shape that most resembles a clean host.
 *
 * So a node is never green because nothing arrived. Green requires a recent
 * check-in AND no open incidents AND nothing the host has told us it cannot
 * see. The three are separate states with separate colours, and a host can
 * be quiet, blind and clean all at once — which is exactly the state worth
 * noticing.
 *
 * BLIND SPOTS ARE SHOWN ON THE NODE, NOT BURIED
 *
 * "auditd not running", "package database unreadable", "no webroots matched"
 * — each of those has already cost this project a missed detection. The
 * webroot patterns matched nothing for seven phases and ten web shells went
 * unreported; it looked precisely like a set of files that never changed.
 * A view that renders that host the same as a genuinely quiet one repeats
 * the mistake in a nicer font.
 */

interface MapServer {
  id: string;
  hostname: string;
  display_name: string | null;
  os_family: string;
  os_version: string | null;
  agent_version: string | null;
  status: string;
  trust: string;
  last_seen_at: string | null;
  check_in_age_seconds: number | null;
  silent: boolean;
  observing: boolean;
  open_incidents: number;
  worst_severity: string | null;
  blind_spots: string[];
}

type State = "silent" | "critical" | "high" | "warn" | "observing" | "clean";

function stateOf(s: MapServer): State {
  // Order matters. Silence outranks severity: an incident list from a host
  // that stopped reporting an hour ago is history, not status.
  if (s.silent) return "silent";
  if (s.worst_severity === "critical") return "critical";
  if (s.worst_severity === "high") return "high";
  if (s.open_incidents > 0 || s.blind_spots.length) return "warn";
  if (s.observing) return "observing";
  return "clean";
}

const LABEL: Record<State, string> = {
  silent: "not reporting",
  critical: "critical",
  high: "high",
  warn: "needs a look",
  observing: "observing",
  clean: "reporting, clean",
};

function Heartbeat({ server }: { server: MapServer }) {
  const age = server.check_in_age_seconds;
  if (age === null) return <span className="faint">never checked in</span>;
  return (
    <span className={server.silent ? "" : "dim"}>
      {server.silent && <span className="pill bad" style={{ marginRight: 6 }}>silent</span>}
      <Since iso={server.last_seen_at} />
    </span>
  );
}

function Node({ server }: { server: MapServer }) {
  const state = stateOf(server);
  return (
    <div
      className={`node node-${state}`}
      onClick={() => navigate(`/servers/${server.id}`)}
      role="button"
      tabIndex={0}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") navigate(`/servers/${server.id}`);
      }}
    >
      <div className="node-head">
        <div className="node-name">{server.hostname}</div>
        <span className={`dot dot-${state}`} title={LABEL[state]} />
      </div>

      <div className="node-state">{LABEL[state]}</div>

      <div className="node-rows">
        <div>
          <span className="faint">incidents</span>
          <span className={server.open_incidents ? "bad-text" : "dim"}>
            {server.open_incidents}
            {server.worst_severity && server.open_incidents > 0
              ? ` · worst ${server.worst_severity}`
              : ""}
          </span>
        </div>
        <div>
          <span className="faint">last seen</span>
          <Heartbeat server={server} />
        </div>
        <div>
          <span className="faint">agent</span>
          <span className="dim mono">{server.agent_version || "–"}</span>
        </div>
        <div>
          <span className="faint">os</span>
          <span className="dim">{server.os_version || server.os_family}</span>
        </div>
      </div>

      {server.trust === "untrusted" && (
        <div className="node-warn">
          Untrusted — anything this host reports about itself is testimony
          from a suspect.
        </div>
      )}

      {server.blind_spots.length > 0 && (
        <div className="node-blind">
          <div className="label" style={{ marginBottom: 4 }}>
            Cannot see
          </div>
          <ul>
            {server.blind_spots.map((b) => (
              <li key={b}>{b}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

export function FleetMap() {
  const live = useLive();
  const { data, error, loading, reload } = useApi<{ servers: MapServer[] }>(
    "/fleet-map",
    [live.servers_at, live.incidents_at, live.open_incidents]
  );

  if (loading) return <Loading />;
  if (error) return <ErrorBox error={error} />;

  const servers = data?.servers ?? [];
  const order: State[] = ["silent", "critical", "high", "warn", "observing", "clean"];
  const sorted = [...servers].sort(
    (a, b) => order.indexOf(stateOf(a)) - order.indexOf(stateOf(b))
  );
  const blind = servers.filter((s) => s.blind_spots.length).length;

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Fleet map</h2>
          <p>
            Live. Worst first. Green means reporting <em>and</em> clean — never
            merely quiet.
          </p>
        </div>
        <button onClick={reload}>Refresh</button>
      </div>

      {!servers.length ? (
        <div className="empty">
          <h3>No servers enrolled</h3>
          <p>
            Mint an enrolment token, then run <code>install.sh</code> on the
            machine you want to watch.
          </p>
        </div>
      ) : (
        <>
          {blind > 0 && (
            <div className="notice">
              <strong>
                {blind} host{blind > 1 ? "s have" : " has"} a blind spot
              </strong>
              <div className="dim" style={{ marginTop: 4 }}>
                A collector that sees nothing and a host where nothing happens
                produce the same empty result. Each node below says what it
                cannot see.
              </div>
            </div>
          )}

          <div className="node-grid">
            {sorted.map((s) => (
              <Node key={s.id} server={s} />
            ))}
          </div>

          <div className="row" style={{ gap: 14, flexWrap: "wrap", marginTop: 16 }}>
            {order.map((s) => (
              <span key={s} className="faint" style={{ fontSize: 12 }}>
                <span className={`dot dot-${s}`} style={{ marginRight: 5 }} />
                {LABEL[s]}
              </span>
            ))}
          </div>
        </>
      )}
    </>
  );
}
