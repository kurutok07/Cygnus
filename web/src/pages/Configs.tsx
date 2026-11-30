import { useState } from "react";
import { api, navigate, num, useApi, useSearch } from "../api";
import { ErrorBox, Loading, Since } from "../components/bits";

/**
 * Configuration: what the file says, what changed, and who disagrees.
 *
 * The landing screen is drift, not a file browser. "Are these forty machines
 * actually the same?" is the question nothing in this console could answer,
 * and it is answerable now only because identical text is one row in
 * config_blobs — so a path with two live versions is a GROUP BY away rather
 * than forty comparisons.
 *
 * EVERYTHING RENDERED HERE CAME OFF A MONITORED HOST
 *
 * Config text and diffs are attacker-influenceable. They go in <pre> as text
 * children, which React escapes. Nothing in this file may build markup from
 * a config value, and none of it may reach dangerouslySetInnerHTML.
 */

interface PathRow {
  path: string;
  hosts: number;
  versions: number;
  gone: number;
  last_change: string;
  drifted: boolean;
}

interface DriftGroup {
  sha256: string;
  hosts: number;
  hostnames: string[];
  snapshot_ids: string[];
  line_count: number;
  truncated: boolean;
  oldest: string;
  newest: string;
}

interface Notable {
  code: string;
  weight: number;
  detail: string;
  line: string;
}

interface Diff {
  before: { snapshot_id: string; hostname: string; path: string; captured_at: string };
  after: { snapshot_id: string; hostname: string; path: string; captured_at: string };
  same_path: boolean;
  truncated: boolean;
  diff: string;
  notable: Notable[];
}

interface Version {
  snapshot_id: string;
  sha256: string;
  mode: string;
  mtime: string;
  redactions: number;
  captured_at: string;
  current: boolean;
  gone_at: string | null;
  line_count: number;
  truncated: boolean;
}

// Weight decides the colour, because weight is the judgement. A rule that
// fires with weight 0 — somebody hardening a config — must not look like a
// problem, and that is the distinction most config tooling throws away.
function severityOf(weight: number): string {
  if (weight >= 40) return "bad";
  if (weight >= 25) return "warn";
  if (weight > 0) return "info";
  return "ok";
}

// ---------------------------------------------------------------------------
// the diff
// ---------------------------------------------------------------------------

function DiffBody({ text }: { text: string }) {
  const lines = text.split("\n");
  return (
    <pre className="diff">
      {lines.map((line, i) => {
        let cls = "";
        if (line.startsWith("+++") || line.startsWith("---")) cls = "d-file";
        else if (line.startsWith("@@")) cls = "d-hunk";
        else if (line.startsWith("+")) cls = "d-add";
        else if (line.startsWith("-")) cls = "d-del";
        return (
          <div key={i} className={cls}>
            {line || " "}
          </div>
        );
      })}
    </pre>
  );
}

function DiffView({
  before,
  after,
  onClose,
}: {
  before: string;
  after: string;
  onClose?: () => void;
}) {
  const qs = new URLSearchParams({ before, after });
  const { data, error, loading } = useApi<Diff>(`/config-diff?${qs}`, [
    before,
    after,
  ]);

  if (loading) return <Loading />;
  if (error) return <ErrorBox error={error} />;
  if (!data) return null;

  const real = data.notable.filter((n) => n.weight > 0);
  const context = data.notable.filter((n) => n.weight === 0);

  return (
    <div className="card" style={{ marginBottom: 18 }}>
      <div className="row" style={{ marginBottom: 10, flexWrap: "wrap" }}>
        <div>
          <div className="label">
            {data.before.hostname} → {data.after.hostname}
          </div>
          <div className="faint mono" style={{ fontSize: 12 }}>
            {data.after.path}
          </div>
        </div>
        <span className="spacer" />
        {onClose && <button onClick={onClose}>Close</button>}
      </div>

      {!data.same_path && (
        <div className="notice" style={{ marginBottom: 10 }}>
          These are two different paths, so this is a comparison rather than
          a change: <code className="mono">{data.before.path}</code> against{" "}
          <code className="mono">{data.after.path}</code>.
        </div>
      )}

      {data.truncated && (
        <div className="notice warn" style={{ marginBottom: 10 }}>
          One of these files was longer than the capture limit, so this is a
          diff of the beginning of it. The rest is not known to be unchanged
          — it is not known at all.
        </div>
      )}

      {/* The rules' reading, above the diff but never instead of it. A rule
          that missed something has to be visible, which it is not if the
          verdict is all anybody sees. */}
      {real.length > 0 ? (
        <div style={{ marginBottom: 12 }}>
          {real.map((n, i) => (
            <div
              key={i}
              className={`notice ${severityOf(n.weight)}`}
              style={{ marginBottom: 6 }}
            >
              <div className="row" style={{ gap: 8 }}>
                <strong>{n.detail}</strong>
                <span className="spacer" />
                <span className={`pill ${severityOf(n.weight)}`}>
                  {n.weight} pts
                </span>
              </div>
              {n.line && (
                <div className="mono faint" style={{ marginTop: 4, fontSize: 12 }}>
                  {n.line}
                </div>
              )}
            </div>
          ))}
        </div>
      ) : (
        <div className="notice ok" style={{ marginBottom: 12 }}>
          Nothing here changes what this host permits. Comments, whitespace
          and blank lines are compared out before the rules run, which is why
          a package upgrade that rewrites a header no longer opens an
          incident.
        </div>
      )}

      {context.length > 0 && (
        <div className="dim" style={{ marginBottom: 12, fontSize: 12 }}>
          Also, scoring nothing:{" "}
          {context.map((n) => n.detail).join("; ")} — recorded because
          somebody tightening a setting is worth knowing next week, not worth
          paging anyone now.
        </div>
      )}

      {data.diff.trim() ? (
        <DiffBody text={data.diff} />
      ) : (
        <div className="empty">
          <p>No textual difference.</p>
          <p className="dim" style={{ fontSize: 12 }}>
            The metadata changed — mode, owner or group — but not a byte of
            the contents.
          </p>
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// one path across the fleet
// ---------------------------------------------------------------------------

function DriftView({ path }: { path: string }) {
  const qs = new URLSearchParams({ path });
  const { data, error, loading } = useApi<{
    path: string;
    groups: DriftGroup[];
    without_it: string[];
  }>(`/config-drift?${qs}`, [path]);
  const [compare, setCompare] = useState<[string, string] | null>(null);

  if (loading) return <Loading />;
  if (error) return <ErrorBox error={error} />;
  if (!data) return null;

  const majority = data.groups[0];

  return (
    <>
      <div className="row" style={{ marginBottom: 14 }}>
        <a
          href="/config"
          onClick={(e) => {
            e.preventDefault();
            navigate("/config");
          }}
        >
          ← all captured files
        </a>
      </div>

      <div className="card" style={{ marginBottom: 18 }}>
        <div className="label mono" style={{ marginBottom: 6 }}>{path}</div>
        <div className="dim" style={{ fontSize: 13 }}>
          {data.groups.length === 1
            ? `Every host that has this file agrees on it (${majority?.hosts ?? 0}).`
            : `${data.groups.length} different versions are live across ${data.groups.reduce(
                (n, g) => n + g.hosts,
                0
              )} hosts.`}
        </div>
      </div>

      {compare && (
        <DiffView
          before={compare[0]}
          after={compare[1]}
          onClose={() => setCompare(null)}
        />
      )}

      {/* Largest group first, so the odd host out is at the bottom and the
          size of the group above it says how odd. One in forty is a far
          stronger statement than twenty in forty. */}
      {data.groups.map((g, i) => (
        <div key={g.sha256} className="card" style={{ marginBottom: 12 }}>
          <div className="row" style={{ flexWrap: "wrap", gap: 10 }}>
            <span className={`pill ${i === 0 ? "neutral" : "warn"}`}>
              {i === 0 ? "most common" : "differs"}
            </span>
            <strong>
              {g.hosts} host{g.hosts === 1 ? "" : "s"}
            </strong>
            <span className="faint mono" style={{ fontSize: 12 }}>
              {g.sha256.slice(0, 12)} · {num(g.line_count)} lines
            </span>
            <span className="spacer" />
            {i > 0 && majority && (
              <button
                onClick={() =>
                  setCompare([majority.snapshot_ids[0], g.snapshot_ids[0]])
                }
              >
                Compare with the majority
              </button>
            )}
          </div>
          <div className="dim" style={{ marginTop: 8, fontSize: 12 }}>
            {g.hostnames.join(", ")}
          </div>
          {g.truncated && (
            <div className="faint" style={{ marginTop: 6, fontSize: 11 }}>
              Captured up to the size limit only.
            </div>
          )}
        </div>
      ))}

      {data.without_it.length > 0 && (
        <div className="card">
          <div className="label" style={{ marginBottom: 6 }}>
            Hosts without this file ({data.without_it.length})
          </div>
          <div className="dim" style={{ fontSize: 12, marginBottom: 8 }}>
            Not a version of it — they have no live copy at all. For a file
            every host in a tier should share, that is a different finding
            from disagreeing about its contents, and easy to miss when it is
            drawn as an empty group.
          </div>
          <div className="mono faint" style={{ fontSize: 12 }}>
            {data.without_it.join(", ")}
          </div>
        </div>
      )}
    </>
  );
}

// ---------------------------------------------------------------------------
// the overview
// ---------------------------------------------------------------------------

export function Configs() {
  const params = useSearch();
  const path = params.get("path");
  const [driftedOnly, setDriftedOnly] = useState(false);

  const { data, error, loading } = useApi<{ paths: PathRow[] }>(
    `/config-paths${driftedOnly ? "?only_drifted=true" : ""}`,
    [driftedOnly]
  );

  if (path) {
    return (
      <>
        <div className="page-head">
          <div>
            <h2>Configuration</h2>
            <p>One file, across every host that has it.</p>
          </div>
        </div>
        <DriftView path={path} />
      </>
    );
  }

  const drifted = (data?.paths || []).filter((p) => p.drifted).length;

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Configuration</h2>
          <p>
            What each host's config actually says — and which hosts disagree.
          </p>
        </div>
      </div>

      {loading && <Loading />}
      {error && <ErrorBox error={error} />}

      {!loading && !error && (
        <>
          {drifted > 0 && !driftedOnly && (
            <div className="notice warn" style={{ marginBottom: 14 }}>
              <strong>
                {drifted} file{drifted === 1 ? " differs" : "s differ"} between
                hosts.
              </strong>
              <div className="dim" style={{ marginTop: 4 }}>
                A file that should be identical across a tier and is not is
                either a change somebody forgot to roll out, or a change
                somebody made on one box and did not mention.
              </div>
            </div>
          )}

          <div className="filters">
            <div className="row" style={{ gap: 8 }}>
              <button
                className={driftedOnly ? "" : "active"}
                onClick={() => setDriftedOnly(false)}
              >
                every file
              </button>
              <button
                className={driftedOnly ? "active" : ""}
                onClick={() => setDriftedOnly(true)}
              >
                only what differs
              </button>
            </div>
          </div>

          <div className="card">
            {data?.paths?.length ? (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Path</th>
                      <th>Hosts</th>
                      <th>Versions</th>
                      <th>Last change</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.paths.map((p) => (
                      <tr key={p.path}>
                        <td className="mono">
                          <a
                            href={`/config?path=${encodeURIComponent(p.path)}`}
                            onClick={(e) => {
                              e.preventDefault();
                              navigate(
                                `/config?path=${encodeURIComponent(p.path)}`
                              );
                            }}
                          >
                            {p.path}
                          </a>
                          {p.gone > 0 && (
                            <span className="pill warn" style={{ marginLeft: 8 }}>
                              gone from {p.gone}
                            </span>
                          )}
                        </td>
                        <td className="faint">{p.hosts}</td>
                        <td>
                          {p.drifted ? (
                            <span className="pill warn">{p.versions}</span>
                          ) : (
                            <span className="faint">1</span>
                          )}
                        </td>
                        <td>
                          <Since iso={p.last_change} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="empty">
                <p>Nothing captured yet.</p>
                <p className="dim" style={{ fontSize: 12 }}>
                  Agents send configuration only after the control plane has
                  told them it understands it, so the first collection after
                  an upgrade carries none and the next one carries all of it.
                  If this stays empty, check that the agents have reported
                  since the upgrade.
                </p>
              </div>
            )}
          </div>
        </>
      )}
    </>
  );
}

// ---------------------------------------------------------------------------
// one host, for the server page
// ---------------------------------------------------------------------------

export function HostConfigs({ serverId }: { serverId: string }) {
  const { data, error, loading } = useApi<{
    configs: {
      snapshot_id: string;
      path: string;
      mode: string;
      redactions: number;
      captured_at: string;
      last_seen_at: string;
      gone_at: string | null;
      line_count: number;
      truncated: boolean;
      versions: number;
      matching_hosts: number;
    }[];
  }>(`/servers/${serverId}/configs`, [serverId]);

  const [open, setOpen] = useState<string | null>(null);

  if (loading) return <Loading />;
  if (error) return <ErrorBox error={error} />;
  if (!data?.configs?.length) {
    return (
      <div className="card mt">
        <div className="label" style={{ marginBottom: 6 }}>Configuration</div>
        <div className="empty">
          <p>Nothing captured from this host yet.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="card mt">
      <div className="label" style={{ marginBottom: 10 }}>
        Configuration ({data.configs.length} files)
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Path</th>
              <th>Mode</th>
              <th>Lines</th>
              <th>Versions</th>
              <th>Matches</th>
              <th>Last change</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {data.configs.map((c) => (
              <tr key={c.snapshot_id}>
                <td className="mono">
                  <a
                    href={`/config?path=${encodeURIComponent(c.path)}`}
                    onClick={(e) => {
                      e.preventDefault();
                      navigate(`/config?path=${encodeURIComponent(c.path)}`);
                    }}
                  >
                    {c.path}
                  </a>
                  {c.gone_at && (
                    <span className="pill bad" style={{ marginLeft: 8 }}>
                      gone
                    </span>
                  )}
                  {c.redactions > 0 && (
                    <span
                      className="pill neutral"
                      style={{ marginLeft: 8 }}
                      title="Secret-looking values were replaced before this left the host"
                    >
                      {c.redactions} redacted
                    </span>
                  )}
                </td>
                <td className="mono faint">{c.mode}</td>
                <td className="faint">{num(c.line_count)}</td>
                <td className="faint">{c.versions}</td>
                <td
                  className={c.matching_hosts === 0 ? "" : "faint"}
                  title="Other hosts with byte-identical contents"
                >
                  {c.matching_hosts === 0 ? (
                    <span className="pill warn">only here</span>
                  ) : (
                    c.matching_hosts
                  )}
                </td>
                <td><Since iso={c.captured_at} /></td>
                <td className="right">
                  {c.versions > 1 && (
                    <button
                      onClick={() =>
                        setOpen(open === c.path ? null : c.path)
                      }
                    >
                      {open === c.path ? "Hide" : "History"}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {open && <FileHistory serverId={serverId} path={open} />}
    </div>
  );
}

function FileHistory({ serverId, path }: { serverId: string; path: string }) {
  const qs = new URLSearchParams({ server_id: serverId, path });
  const { data, error, loading } = useApi<{ versions: Version[] }>(
    `/config-history?${qs}`,
    [serverId, path]
  );
  const [compare, setCompare] = useState<[string, string] | null>(null);

  if (loading) return <Loading />;
  if (error) return <ErrorBox error={error} />;
  if (!data) return null;

  return (
    <div style={{ marginTop: 14 }}>
      <div className="label mono" style={{ marginBottom: 8, fontSize: 12 }}>
        {path}
      </div>
      {compare && (
        <DiffView
          before={compare[0]}
          after={compare[1]}
          onClose={() => setCompare(null)}
        />
      )}
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Captured</th><th>Mode</th><th>Lines</th>
              <th>Redacted</th><th></th>
            </tr>
          </thead>
          <tbody>
            {data.versions.map((v, i) => (
              <tr key={v.snapshot_id}>
                <td>
                  <Since iso={v.captured_at} />
                  {v.current && (
                    <span className="pill ok" style={{ marginLeft: 8 }}>
                      current
                    </span>
                  )}
                </td>
                <td className="mono faint">{v.mode}</td>
                <td className="faint">{num(v.line_count)}</td>
                <td className="faint">{v.redactions || "—"}</td>
                <td className="right">
                  {/* Against the version before it, which is the question
                      "what did this edit do" rather than "what has changed
                      since March". */}
                  {i < data.versions.length - 1 && (
                    <button
                      onClick={() =>
                        setCompare([
                          data.versions[i + 1].snapshot_id,
                          v.snapshot_id,
                        ])
                      }
                    >
                      What changed
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
