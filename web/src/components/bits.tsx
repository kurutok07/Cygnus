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

// ---------------------------------------------------------------------------
// the entity-bearing payload keys
// ---------------------------------------------------------------------------

/**
 * Which payload fields are values worth pivoting on, and what each one means.
 *
 * This mirrors event_entity_rows in migration 016, which is the single
 * definition on the server side. The duplication is deliberate and the
 * failure mode is mild: a key missing here is still extracted and still
 * findable by search, it just does not become a link in a payload view. A
 * key here that the server does not extract would link to a 404, which is
 * why a backend test (test_entities.py) reads this list and compares it to
 * the migration.
 *
 * The meanings matter more than they look. "exe_path" and "path" are both
 * paths; one was executed and the other was written to, and a reader
 * scanning a payload should not have to know the schema to tell them apart.
 */
export const ENTITY_KEYS: {
  key: string;
  type: "ip" | "user" | "sha256" | "path" | "port";
  meaning: string;
}[] = [
  { key: "source_ip", type: "ip", meaning: "connected from here" },
  { key: "username", type: "user", meaning: "acted as this user" },
  { key: "owner", type: "user", meaning: "owns the schedule" },
  { key: "exe_sha256", type: "sha256", meaning: "this binary ran" },
  { key: "sha256", type: "sha256", meaning: "this file's contents" },
  { key: "sha256_before", type: "sha256", meaning: "contents before the change" },
  { key: "sha256_after", type: "sha256", meaning: "contents after the change" },
  { key: "content_sha256", type: "sha256", meaning: "the cron entry's contents" },
  { key: "exe_path", type: "path", meaning: "ran from here" },
  { key: "path", type: "path", meaning: "this file changed" },
  { key: "cwd", type: "path", meaning: "a process sat here" },
  { key: "file_path", type: "path", meaning: "the schedule lives here" },
  { key: "local_port", type: "port", meaning: "listening here" },
];

export const ROLE_MEANING: Record<string, string> = Object.fromEntries(
  ENTITY_KEYS.map((e) => [e.key, e.meaning])
);

/**
 * Every pivotable value in one event, as links.
 *
 * Put wherever a payload is shown. Reading an event, seeing an address and
 * then retyping it into a search box is the step the entity layer exists to
 * remove, and it is only removed if the value under the cursor is already a
 * link.
 */
export function PayloadEntities({ payload }: { payload: Record<string, any> }) {
  if (!payload) return null;
  const found = ENTITY_KEYS.filter(
    (e) => payload[e.key] !== null && payload[e.key] !== undefined &&
           payload[e.key] !== ""
  );
  if (!found.length) return null;

  return (
    <div className="row" style={{ flexWrap: "wrap", gap: 10, marginBottom: 8 }}>
      {found.map((e) => {
        const raw = String(payload[e.key]);
        return (
          <span key={e.key} className="entity-chip" title={e.meaning}>
            <span className="faint" style={{ fontSize: 10 }}>{e.meaning}</span>
            <EntityLink type={e.type} value={raw}>
              <span className="mono" style={{ fontSize: 12 }}>
                {e.type === "sha256" ? raw.slice(0, 16) : raw}
              </span>
            </EntityLink>
          </span>
        );
      })}
    </div>
  );
}
