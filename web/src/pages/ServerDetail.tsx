import { navigate, num, useApi } from "../api";
import { HostConfigs } from "./Configs";
import { Can } from "../App";
import { ErrorBox, Loading, Since, StatusPill, TrustPill } from "../components/bits";
import { BaselinePanel } from "../components/BaselinePanel";
import { Events } from "./Events";

interface Detail {
  id: string; hostname: string; display_name: string | null;
  os_family: string; os_version: string | null; agent_version: string | null;
  status: string; trust: string; trust_note: string | null; owner_note: string | null;
  last_seen_at: string | null; observation_until: string | null; created_at: string;
  event_count: number;
  event_breakdown: Record<string, number>;
  collections: { agent_run_id: string; collected_at: string; received_at: string;
                 event_count: number; signature_ok: boolean }[];
}

export function ServerDetail({ id }: { id: string }) {
  const { data, error, loading } = useApi<Detail>(`/servers/${id}`);

  if (loading) return <Loading />;
  if (error) return <ErrorBox error={error} />;
  if (!data) return null;

  const observing =
    data.observation_until && new Date(data.observation_until) > new Date();

  return (
    <>
      <div className="page-head">
        <div>
          <a href="/fleet" onClick={(e) => { e.preventDefault(); navigate("/fleet"); }}>
            ← Fleet
          </a>
          <h2 style={{ marginTop: 6 }}>{data.hostname}</h2>
          <p>{data.os_version || data.os_family} · agent {data.agent_version || "unknown"}</p>
        </div>
        <div className="row">
          <Can resource="action_jobs" verb="approve_investigative" serverId={id}
               label="Investigate" />
          <Can resource="action_jobs" verb="approve_destructive" serverId={id}
               label="Take action" />
        </div>
      </div>

      {data.trust === "untrusted" && (
        <div className="notice bad">
          <strong>This server is marked untrusted</strong>
          <div className="dim" style={{ marginTop: 4 }}>
            Everything below is testimony from a suspect. An attacker with root can
            forge it. Nothing from this host may update the knowledge base.
            {data.trust_note ? ` — ${data.trust_note}` : ""}
          </div>
        </div>
      )}

      {observing && (
        <div className="notice">
          <strong>Learning mode</strong>
          <div className="dim" style={{ marginTop: 4 }}>
            Recording a baseline until <Since iso={data.observation_until} />. Nothing
            alerts during this window. Never build a baseline on a host you
            suspect is already compromised.
          </div>
        </div>
      )}

      <div className="grid c4" style={{ marginBottom: 18 }}>
        <div className="card stat">
          <div className="label">Status</div>
          <div style={{ marginTop: 8 }}><StatusPill status={data.status} /></div>
        </div>
        <div className="card stat">
          <div className="label">Trust</div>
          <div style={{ marginTop: 8 }}><TrustPill trust={data.trust} /></div>
        </div>
        <div className="card stat">
          <div className="label">Events</div>
          <div className="value">{num(data.event_count)}</div>
        </div>
        <div className="card stat">
          <div className="label">Last check-in</div>
          <div className="value" style={{ fontSize: 19 }}><Since iso={data.last_seen_at} /></div>
        </div>
      </div>

      <div className="grid c2" style={{ marginBottom: 20 }}>
        <div className="card">
          <div className="label" style={{ marginBottom: 10 }}>Event breakdown</div>
          <table>
            <tbody>
              {Object.entries(data.event_breakdown).map(([k, v]) => (
                <tr key={k}>
                  <td style={{ padding: "5px 0", border: "none" }}>{k}</td>
                  <td className="right mono" style={{ padding: "5px 0", border: "none" }}>
                    {num(v)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="card">
          <div className="label" style={{ marginBottom: 10 }}>Recent collections</div>
          <table>
            <tbody>
              {data.collections.slice(0, 8).map((c) => (
                <tr key={c.agent_run_id}>
                  <td style={{ padding: "5px 0", border: "none" }}>
                    <Since iso={c.collected_at} />
                  </td>
                  <td className="right mono" style={{ padding: "5px 0", border: "none" }}>
                    {c.event_count}
                  </td>
                  <td className="right" style={{ padding: "5px 0", border: "none", width: 60 }}>
                    <span className={`pill ${c.signature_ok ? "ok" : "bad"}`}>
                      {c.signature_ok ? "signed" : "BAD SIG"}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Before the raw events, because "what does this box permit" is
          usually the question somebody arrived with, and the event list
          answers "what did it do". */}
      <HostConfigs serverId={id} />

      <Events serverId={id} />

      <BaselinePanel serverId={id} />
    </>
  );
}
