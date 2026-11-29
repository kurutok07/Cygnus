import { ago } from "../api";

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
