import { useState } from "react";
import { api, useApi } from "../api";
import { Can, useToast } from "../App";
import { Since } from "./bits";

interface Entry {
  id: string;
  dimension: string;
  key: string;
  sample: Record<string, any>;
  state: string;
  occurrence_count: number;
  first_seen: string;
  last_seen: string;
  suppress_reason: string | null;
  suppressed_by: string | null;
}

interface Baselines {
  implemented: boolean;
  states: string[];
  counts: Record<string, number>;
  entries: Entry[];
}

const DIMENSIONS = ["", "process", "cron", "port", "file"];

function StatePill({ state }: { state: string }) {
  const cls =
    state === "benign" ? "ok"
    : state === "suppressed" ? "neutral"
    : state === "watch" ? "warn"
    : "info";
  return <span className={`pill ${cls}`}>{state}</span>;
}

/**
 * What this server considers normal, and the one place a human overrides it.
 *
 * Two states look similar and are not. `benign` is what the baseline learned
 * by seeing something three times. `suppressed` is what an operator decided,
 * and it is the only one the ungated rules honour — `exe_deleted` and
 * `unpackaged_daemon_name` deliberately ignore the baseline so that surviving
 * an observation window confers no permanent invisibility, which means
 * suppression is the only way to ever silence them.
 *
 * That makes this panel the switch for the noisiest rules in the system, so it
 * asks for a reason and writes both to the audit log.
 */
export function BaselinePanel({ serverId }: { serverId: string }) {
  const [dimension, setDimension] = useState("");
  const [state, setState] = useState("");
  const [q, setQ] = useState("");
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState<Entry | null>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const toast = useToast();

  const params = new URLSearchParams();
  if (dimension) params.set("dimension", dimension);
  if (state) params.set("state", state);
  if (q) params.set("q", q);

  const { data, error, loading, reload } = useApi<Baselines>(
    open ? `/servers/${serverId}/baselines?${params}` : null,
    [dimension, state, q]
  );

  async function setEntryState(entry: Entry, next: string, why: string) {
    setBusy(true);
    try {
      await api(`/baselines/${entry.id}`, {
        method: "PATCH",
        body: JSON.stringify({ state: next, reason: why || null }),
      });
      toast({
        kind: "info",
        title: `Marked ${next}`,
        body: next === "suppressed"
          ? "Rules that ignore the baseline will now stay quiet about this."
          : undefined,
      });
      setEditing(null);
      setReason("");
      reload();
    } catch {
      toast({ kind: "error", title: "Could not change that entry" });
    } finally {
      setBusy(false);
    }
  }

  if (!open) {
    return (
      <div className="card mt">
        <div className="row">
          <div className="label">Baseline</div>
          <span className="spacer" />
          <button onClick={() => setOpen(true)}>
            Show what this server considers normal
          </button>
        </div>
      </div>
    );
  }

  const counts = data?.counts ?? {};

  return (
    <div className="card mt">
      <div className="row" style={{ marginBottom: 12, flexWrap: "wrap" }}>
        <div className="label">Baseline</div>
        {Object.entries(counts).map(([s, n]) => (
          <span key={s} className="pill neutral">{s} {n}</span>
        ))}
        <span className="spacer" />
        <button onClick={() => setOpen(false)}>Hide</button>
      </div>

      <p className="dim" style={{ fontSize: 13, marginTop: 0 }}>
        Identities this server has shown. <strong>benign</strong> was learned
        automatically after repeated sightings; <strong>suppressed</strong> is a
        decision you made, and it is the only one that silences rules which
        deliberately ignore the baseline.
      </p>

      <div className="filters">
        <div>
          <label>Dimension</label>
          <select value={dimension} onChange={(e) => setDimension(e.target.value)}>
            {DIMENSIONS.map((d) => (
              <option key={d} value={d}>{d || "all"}</option>
            ))}
          </select>
        </div>
        <div>
          <label>State</label>
          <select value={state} onChange={(e) => setState(e.target.value)}>
            <option value="">all</option>
            {(data?.states ?? []).map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
        </div>
        <div style={{ flex: 1, minWidth: 220 }}>
          <label>Search identity</label>
          <input
            value={q}
            placeholder="php-fpm, /tmp, :8080…"
            onChange={(e) => setQ(e.target.value)}
          />
        </div>
      </div>

      {loading && <p className="dim">Loading…</p>}
      {error && (
        <div className="notice bad">
          You don't have permission to read this server's baseline.
        </div>
      )}

      {data && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th style={{ width: 80 }}>Dimension</th>
                <th>Identity</th>
                <th style={{ width: 60 }} className="right">Seen</th>
                <th style={{ width: 100 }}>State</th>
                <th style={{ width: 100 }}>Last</th>
                <th style={{ width: 170 }}></th>
              </tr>
            </thead>
            <tbody>
              {data.entries.map((e) => (
                <tr key={e.id}>
                  <td className="dim">{e.dimension}</td>
                  <td>
                    {/* Attacker-chosen text. React escapes it; it is shown
                        monospaced and truncated so a long identity cannot
                        push the controls off screen. */}
                    <div className="mono trunc" title={e.key} style={{ maxWidth: 420 }}>
                      {e.key}
                    </div>
                    {e.suppress_reason && (
                      <div className="faint" style={{ fontSize: 11, marginTop: 2 }}>
                        suppressed by {e.suppressed_by}: {e.suppress_reason}
                      </div>
                    )}
                  </td>
                  <td className="right mono">{e.occurrence_count}</td>
                  <td><StatePill state={e.state} /></td>
                  <td className="dim"><Since iso={e.last_seen} /></td>
                  <td>
                    <div className="row">
                      {e.state !== "suppressed" ? (
                        <Can
                          resource="baselines"
                          verb="update"
                          serverId={serverId}
                          label="Suppress"
                          onClick={() => { setEditing(e); setReason(""); }}
                        />
                      ) : (
                        <Can
                          resource="baselines"
                          verb="update"
                          serverId={serverId}
                          label="Un-suppress"
                          onClick={() => setEntryState(e, "benign", "")}
                        />
                      )}
                      {e.state !== "watch" && (
                        <Can
                          resource="baselines"
                          verb="update"
                          serverId={serverId}
                          label="Watch"
                          onClick={() => setEntryState(e, "watch", "")}
                        />
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {!data.entries.length && (
            <p className="dim" style={{ fontSize: 13 }}>
              Nothing matches. During the observation window entries accumulate
              here without anything being scored.
            </p>
          )}
        </div>
      )}

      {editing && (
        <div className="notice" style={{ marginTop: 14 }}>
          <strong>Suppress this identity?</strong>
          <div className="mono dim" style={{ fontSize: 12, margin: "6px 0 10px" }}>
            {editing.key}
          </div>
          <p className="dim" style={{ fontSize: 13 }}>
            Cygnus will stop opening incidents about this on this server —
            including from rules that otherwise ignore the baseline entirely.
            Your name and reason are recorded in the audit log.
          </p>
          <div className="field">
            <label>Why is this normal?</label>
            <input
              value={reason}
              placeholder="Vendor-installed LiteSpeed; runs from its own tmp dir"
              onChange={(e) => setReason(e.target.value)}
              onKeyDown={(e) =>
                e.key === "Enter" && reason && setEntryState(editing, "suppressed", reason)
              }
            />
          </div>
          <div className="row">
            <button
              className="primary"
              disabled={busy || !reason}
              onClick={() => setEntryState(editing, "suppressed", reason)}
            >
              {busy ? "Saving…" : "Suppress"}
            </button>
            <button onClick={() => setEditing(null)}>Cancel</button>
          </div>
        </div>
      )}
    </div>
  );
}
