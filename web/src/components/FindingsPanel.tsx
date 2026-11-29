import { useState } from "react";
import { api, useApi, useAuth } from "../api";
import { Loading, ErrorBox } from "./bits";

/**
 * What a person found, recorded against the incident.
 *
 * Everything else on this page is machine output — triage signals, the
 * attack map, the model's prose. This is the one place an investigation
 * lands, and it is usually the larger half of an incident report.
 *
 * The kinds are deliberately few. A form with fifteen fields does not get
 * filled in at 3am, and an investigation that isn't recorded may as well not
 * have happened.
 */

type Kind = "observation" | "indicator" | "action_taken" | "attribution";

interface Finding {
  id: string;
  kind: Kind;
  title: string;
  detail: string | null;
  ioc_type: string | null;
  ioc_value: string | null;
  occurred_at: string | null;
  author: string | null;
  source: string;
  created_at: string;
}

const KINDS: { key: Kind; label: string; hint: string }[] = [
  { key: "observation", label: "Observation",
    hint: "What you found, and how you found it." },
  { key: "indicator", label: "Indicator",
    hint: "A hash, address, path or filename someone else can search for." },
  { key: "action_taken", label: "Action taken",
    hint: "Something you changed on the server, and when." },
  { key: "attribution", label: "Identification",
    hint: "What the thing is, with a source if you have one." },
];

const IOC_TYPES = ["sha256", "sha1", "md5", "ipv4", "ipv6", "domain", "url", "path", "filename"];

function when(iso: string | null): string {
  if (!iso) return "—";
  return new Date(iso).toLocaleString();
}

export function FindingsPanel({
  incidentId,
  serverId,
}: {
  incidentId: string;
  serverId?: string | null;
}) {
  // Server-scoped, like every other permission check here. The API enforces
  // it again regardless — anything the browser decides is a suggestion.
  const { can } = useAuth();
  const { data, error, loading, reload } = useApi<{ findings: Finding[] }>(
    `/incidents/${incidentId}/findings`
  );

  const [open, setOpen] = useState(false);
  const [kind, setKind] = useState<Kind>("observation");
  const [title, setTitle] = useState("");
  const [detail, setDetail] = useState("");
  const [iocType, setIocType] = useState("sha256");
  const [iocValue, setIocValue] = useState("");
  const [occurredAt, setOccurredAt] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const canWrite = can("incidents", "update", serverId);
  const canDelete = can("incidents", "delete", serverId);

  async function submit(e: any) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      await api(`/incidents/${incidentId}/findings`, {
        method: "POST",
        body: JSON.stringify({
          kind,
          title: title.trim(),
          detail: detail.trim() || null,
          ioc_type: kind === "indicator" ? iocType : null,
          ioc_value: kind === "indicator" ? iocValue.trim() : null,
          occurred_at:
            kind === "action_taken" && occurredAt
              ? new Date(occurredAt).toISOString()
              : null,
        }),
      });
      setTitle(""); setDetail(""); setIocValue(""); setOccurredAt("");
      setOpen(false);
      reload();
    } catch (e: any) {
      setErr(
        typeof e?.body?.detail === "string" ? e.body.detail : "Could not save."
      );
    } finally {
      setBusy(false);
    }
  }

  async function remove(id: string) {
    if (!confirm("Remove this from the incident record?")) return;
    try {
      await api(`/incidents/${incidentId}/findings/${id}`, { method: "DELETE" });
      reload();
    } catch {
      setErr("Could not remove that.");
    }
  }

  if (loading) return <div className="card mt"><Loading /></div>;
  if (error) return <div className="card mt"><ErrorBox error={error} /></div>;

  const all = data?.findings ?? [];
  const group = (k: Kind) => all.filter((f) => f.kind === k);

  return (
    <div className="card mt">
      <div className="row" style={{ marginBottom: 6 }}>
        <div className="label">Investigation</div>
        <span className="spacer" />
        {canWrite && (
          <button onClick={() => setOpen(!open)}>
            {open ? "Cancel" : "Add finding"}
          </button>
        )}
      </div>

      <p className="faint" style={{ fontSize: 12, marginTop: 0, marginBottom: 14 }}>
        What a person established, as distinct from what the rules detected.
        Everything here appears in both reports, attributed to whoever recorded
        it.
      </p>

      {err && <div className="err" style={{ marginBottom: 12 }}>{err}</div>}

      {open && (
        <form onSubmit={submit} className="finding-form">
          <div className="kind-row">
            {KINDS.map((k) => (
              <label key={k.key} className={kind === k.key ? "kind on" : "kind"}>
                <input
                  type="radio"
                  name="kind"
                  checked={kind === k.key}
                  onChange={() => setKind(k.key)}
                />
                {k.label}
              </label>
            ))}
          </div>
          <p className="faint" style={{ fontSize: 11.5, margin: "0 0 10px" }}>
            {KINDS.find((k) => k.key === kind)?.hint}
          </p>

          {kind === "indicator" && (
            <div className="row" style={{ gap: 8, marginBottom: 8 }}>
              <select value={iocType} onChange={(e) => setIocType(e.target.value)}>
                {IOC_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
              </select>
              <input
                style={{ flex: 1 }}
                placeholder="value"
                value={iocValue}
                onChange={(e) => setIocValue(e.target.value)}
                required
              />
            </div>
          )}

          {kind === "action_taken" && (
            <input
              type="datetime-local"
              value={occurredAt}
              onChange={(e) => setOccurredAt(e.target.value)}
              style={{ marginBottom: 8 }}
            />
          )}

          <input
            placeholder={
              kind === "indicator" ? "what it is" : "one line, what you found"
            }
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            required
            maxLength={300}
            style={{ width: "100%", marginBottom: 8 }}
          />
          <textarea
            placeholder="detail, evidence, the command you ran (optional)"
            value={detail}
            onChange={(e) => setDetail(e.target.value)}
            rows={3}
            maxLength={8000}
            style={{ width: "100%", marginBottom: 8 }}
          />
          <button className="primary" disabled={busy || !title.trim()}>
            {busy ? "Saving…" : "Record it"}
          </button>
        </form>
      )}

      {all.length === 0 && !open && (
        <p className="dim" style={{ fontSize: 13, margin: 0 }}>
          Nothing recorded yet. The reports will show what the rules found and
          nothing else.
        </p>
      )}

      {KINDS.map(({ key, label }) => {
        const items = group(key);
        if (!items.length) return null;
        return (
          <div key={key} style={{ marginTop: 16 }}>
            <div className="label" style={{ marginBottom: 8 }}>
              {label} ({items.length})
            </div>
            {items.map((f) => (
              <div key={f.id} className="f-item">
                <div className="row" style={{ alignItems: "flex-start" }}>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    {f.kind === "indicator" ? (
                      <div>
                        <span className="f-ioctype">{f.ioc_type}</span>
                        {/* Attacker-controlled. React escapes it. */}
                        <code className="f-ioc">{f.ioc_value}</code>
                      </div>
                    ) : null}
                    <div className="f-title">{f.title}</div>
                    {f.detail && <div className="f-detail">{f.detail}</div>}
                    <div className="f-by">
                      {f.author ?? "unknown"}
                      {f.source === "imported" && " · imported"}
                      {f.occurred_at && ` · happened ${when(f.occurred_at)}`}
                    </div>
                  </div>
                  {canDelete && (
                    <button className="ghost" onClick={() => remove(f.id)}>
                      Remove
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        );
      })}
    </div>
  );
}
