import { useApi } from "../api";
import { Loading, ErrorBox } from "./bits";

/**
 * The sequence of an incident, as a timeline.
 *
 * THE DESIGN CONSTRAINT THAT SHAPES ALL OF THIS
 *
 * Two kinds of link exist and they must never look the same. An `observed`
 * link was recorded by the kernel or the filesystem — a process's parent, the
 * same file, the same cron entry. A `circumstantial` one means only that two
 * things shared an account or happened close together.
 *
 * A timeline that draws both identically is a machine for inventing
 * intrusions: a scanner hammering port 22 all day and a cron job firing forty
 * seconds later become a break-in, and somebody takes a production server
 * offline over it. So the distinction is carried in the *words* ("directly
 * follows" against "may be related to") and not only in a colour, because
 * colour does not survive a screenshot pasted into a ticket, and roughly one
 * man in twelve cannot read the difference anyway.
 */

interface Node {
  id: number;
  event_type: string;
  at: string | null;
  stage: string;
  stage_label: string;
  subject: string;
  actor: string | null;
  transient: boolean;
  exec_count: number | null;
}

interface Link {
  from: number;
  to: number;
  kind: "observed" | "circumstantial";
  basis: string;
  detail: string;
}

interface AttackMapData {
  nodes: Node[];
  links: Link[];
  stages: { key: string; label: string }[];
  span_seconds: number | null;
  observed_links: number;
  circumstantial_links: number;
  confidence_note: string;
  gaps: string[];
}

function duration(seconds: number): string {
  if (seconds < 60) return `${seconds} seconds`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} minutes`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)} hours`;
  return `${Math.round(seconds / 86400)} days`;
}

/**
 * Time of day, plus the date when the incident spans more than one.
 *
 * Showing the time alone made a two-day timeline read as though it were out
 * of order: 18:21 followed by 11:20 followed by 11:11 is correct across
 * three days and looks like a sorting bug. The ordering was right and the
 * label was lying about it, which is the worse of the two failures — a
 * visibly broken sort gets reported, a quietly confusing one gets believed.
 */
function clock(iso: string | null, withDate: boolean): string {
  if (!iso) return "—";
  const d = new Date(iso);
  const t = d.toLocaleTimeString([], {
    hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
  if (!withDate) return t;
  return `${d.toLocaleDateString([], { day: "2-digit", month: "short" })} ${t}`;
}

/** Does this incident cross a day boundary in the viewer's timezone? */
function spansDays(nodes: Node[]): boolean {
  const days = new Set(
    nodes
      .filter((n) => n.at)
      .map((n) => new Date(n.at as string).toDateString())
  );
  return days.size > 1;
}

export function AttackMap({ incidentId }: { incidentId: string }) {
  const { data, error, loading } = useApi<AttackMapData>(
    `/incidents/${incidentId}/attack-map`
  );

  if (loading) return <div className="card mt"><Loading /></div>;
  if (error) return <div className="card mt"><ErrorBox error={error} /></div>;
  if (!data || !data.nodes.length) return null;

  // Links grouped by the event they point at.
  const incoming: Record<number, Link[]> = {};
  for (const l of data.links) (incoming[l.to] ||= []).push(l);

  const multiDay = spansDays(data.nodes);

  return (
    <div className="card mt">
      <div className="row" style={{ marginBottom: 4 }}>
        <div className="label">What happened, in order</div>
        <span className="spacer" />
        <span className="faint" style={{ fontSize: 12 }}>
          {data.nodes.length} events
          {data.span_seconds !== null && ` over ${duration(data.span_seconds)}`}
        </span>
      </div>

      <p className="faint" style={{ fontSize: 12, marginTop: 0, marginBottom: 14 }}>
        Reconstructed from recorded events by fixed rules. No model was
        involved, and the same evidence always produces the same timeline.
      </p>

      <ol className="timeline">
        {data.nodes.map((n) => {
          const links = incoming[n.id] || [];
          return (
            <li key={n.id} className={`tl-item stage-${n.stage}`}>
              <div className="tl-meta">
                <span className="mono">{clock(n.at, multiDay)}</span>
                <span className="tl-stage">{n.stage_label}</span>
                {n.actor && <span className="dim">{n.actor}</span>}
              </div>

              {/* Attacker-controlled. React escapes it; never dangerouslySetInnerHTML. */}
              <div className="tl-subject mono">{n.subject}</div>

              <div className="tl-flags">
                {n.exec_count && n.exec_count > 1 && (
                  <span className="tl-count">ran {n.exec_count} times</span>
                )}
                {n.transient && (
                  <span className="tl-transient" title="Recorded by the kernel as it ran">
                    short-lived — already exited, will not show in ps
                  </span>
                )}
              </div>

              {links.map((l, i) => (
                <div
                  key={i}
                  className={l.kind === "observed" ? "tl-link observed" : "tl-link guess"}
                >
                  <strong>
                    {l.kind === "observed" ? "Directly follows" : "May be related to"}
                  </strong>{" "}
                  the event above — {l.detail}
                </div>
              ))}
            </li>
          );
        })}
      </ol>

      <div className="tl-confidence">
        <div className="label" style={{ marginBottom: 6 }}>
          How much of this was observed
        </div>
        <p style={{ margin: 0, fontSize: 13 }}>{data.confidence_note}</p>
      </div>

      {data.gaps.length > 0 && (
        <div className="tl-gaps">
          <div className="label" style={{ marginBottom: 6 }}>
            What this timeline cannot show
          </div>
          <ul style={{ margin: 0, paddingLeft: 18, fontSize: 13 }}>
            {data.gaps.map((g, i) => (
              <li key={i} style={{ marginBottom: 4 }}>{g}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
