import { ago, navigate } from "../api";

export function StatusPill({ status }: { status: string }) {
  const cls =
    status === "active" ? "ok"
    : status === "observing" ? "info"
    : status === "stale" ? "warn"
    : status === "disabled" ? "neutral"
    : "neutral";
  return <span className={`pill ${cls}`}>{status}</span>;
}

export function TrustPill({ trust }: { trust: string }) {
  const cls =
    trust === "trusted" ? "ok"
    : trust === "provisional" ? "warn"
    : "bad";
  return <span className={`pill ${cls}`}>{trust}</span>;
}

export function SeverityPill({ severity }: { severity: string }) {
  const cls =
    severity === "critical" || severity === "high" ? "bad"
    : severity === "medium" ? "warn"
    : severity === "low" ? "info"
    : "neutral";
  return <span className={`pill ${cls}`}>{severity}</span>;
}

export function EventPill({ type }: { type: string }) {
  // Colour by what the event means, not by category. A deleted file and a new
  // cron entry are not the same kind of news.
  const cls =
    type.startsWith("auth_fail") ? "warn"
    : type === "agent_error" ? "bad"
    : type.startsWith("file_") ? "info"
    : type.startsWith("cron_") ? "warn"
    : type.startsWith("port_") ? "info"
    : "neutral";
  return <span className={`pill ${cls}`}>{type}</span>;
}

export function Since({ iso }: { iso: string | null }) {
  return (
    <span title={iso || "never"} className="nowrap">
      {ago(iso)}
    </span>
  );
}

export function Loading() {
  return <div className="empty"><p>Loading…</p></div>;
}

export function ErrorBox({ error }: { error: any }) {
  const forbidden = error?.status === 403;
  return (
    <div className={`notice ${forbidden ? "" : "bad"}`}>
      <strong>{forbidden ? "Not permitted" : "Something went wrong"}</strong>
      <div className="dim" style={{ marginTop: 4 }}>
        {typeof error?.body?.detail === "object"
          ? error.body.detail.message
          : error?.message || "Unknown error"}
      </div>
    </div>
  );
}

/** Shown for phases that do not exist yet. Never pretends to be empty data. */
export function NotBuilt({
  phase,
  message,
  what,
}: {
  phase: string;
  message: string;
  what: string;
}) {
  return (
    <div className="empty">
      <h3>{what} is not built yet</h3>
      <p>{message}</p>
      <p style={{ marginTop: 14 }}>
        <span className="pill neutral">planned for {phase}</span>
      </p>
    </div>
  );
}

// ---------------------------------------------------------------------------
// pivoting on a value
// ---------------------------------------------------------------------------

/**
 * Makes a value in any table clickable, landing on everywhere else it appears.
 *
 * This is the whole investigation loop in one component, and it belongs in the
 * shared bits rather than on the investigation page: the pivot is only worth
 * having if you can reach it from the row you are already looking at. Reading
 * an event, seeing an address, and having to retype it into a search box is
 * the manual step this phase exists to remove.
 *
 * The value goes in the query string, not a path segment. Paths are entities,
 * so /investigate/path//var/www/.x would need double-encoding and would be
 * unreadable in a link pasted into a ticket.
 */
export function EntityLink({
  type,
  value,
  children,
  title,
}: {
  type: "ip" | "user" | "sha256" | "path" | "port";
  value: string | null | undefined;
  children?: any;
  title?: string;
}) {
  if (!value) return <span className="faint">—</span>;
  const to = `/investigate?entity_type=${type}&value=${encodeURIComponent(value)}`;
  return (
    <a
      href={to}
      className="entity-link"
      title={title || `Everywhere this ${type} appears`}
      onClick={(e) => {
        e.preventDefault();
        navigate(to);
      }}
    >
      {children || value}
    </a>
  );
}

/** A short hash, with the whole thing on hover and in the pivot link. */
export function Hash({ value }: { value: string | null | undefined }) {
  if (!value) return <span className="faint">—</span>;
  return (
    <EntityLink type="sha256" value={value}>
      <code className="mono">{value.slice(0, 12)}</code>
    </EntityLink>
  );
}
