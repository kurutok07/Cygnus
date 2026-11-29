import { useState } from "react";
import { api, navigate, useApi, useLive } from "../api";
import { ErrorBox, Loading, Since } from "../components/bits";
import { Can, useToast } from "../App";

interface ReportRow {
  id: string;
  incident_id: string;
  incident_title: string;
  hostname: string;
  severity: string;
  audience: string;
  title: string;
  created_at: string;
  published_at: string | null;
}

function SeverityPill({ severity }: { severity: string }) {
  const cls =
    severity === "critical" || severity === "high" ? "bad"
    : severity === "medium" ? "warn"
    : severity === "low" ? "info"
    : "neutral";
  return <span className={`pill ${cls}`}>{severity}</span>;
}

function AudiencePill({ audience }: { audience: string }) {
  return (
    <span className={`pill ${audience === "client" ? "info" : "neutral"}`}>
      {audience}
    </span>
  );
}

export function Reports() {
  const live = useLive();
  const { data, error, loading, reload } = useApi<
    { implemented: boolean; reports: ReportRow[] }
  >("/reports", [live.reports_at]);
  const toast = useToast();

  if (loading) return <Loading />;
  if (error) return <ErrorBox error={error} />;

  const reports = data?.reports ?? [];

  async function publish(id: string) {
    try {
      await api(`/reports/${id}/publish`, { method: "POST" });
      toast({ kind: "info", title: "Marked as sent" });
      reload();
    } catch {
      toast({ kind: "error", title: "Could not mark this report as sent" });
    }
  }

  async function remove(id: string) {
    try {
      await api(`/reports/${id}`, { method: "DELETE" });
      reload();
    } catch {
      toast({ kind: "error", title: "Could not delete this report" });
    }
  }

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Reports</h2>
          <p>Written findings, for engineers and for clients.</p>
        </div>
        <button onClick={reload}>Refresh</button>
      </div>

      {!reports.length ? (
        <div className="empty">
          <h3>No reports yet</h3>
          <p>
            Open an incident and generate one. Both views are built from the
            same evidence — the engineer report carries the raw findings and the
            arithmetic, the client report carries the same facts in plain
            language.
          </p>
        </div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th style={{ width: 90 }}>Severity</th>
                <th style={{ width: 90 }}>Audience</th>
                <th>Report</th>
                <th style={{ width: 110 }}>Host</th>
                <th style={{ width: 100 }}>Created</th>
                <th style={{ width: 210 }}></th>
              </tr>
            </thead>
            <tbody>
              {reports.map((r) => (
                <tr key={r.id}>
                  <td><SeverityPill severity={r.severity} /></td>
                  <td><AudiencePill audience={r.audience} /></td>
                  <td>
                    <div style={{ fontWeight: 500 }}>{r.title}</div>
                    {r.published_at && (
                      <span className="pill ok" style={{ marginTop: 4 }}>
                        sent <Since iso={r.published_at} />
                      </span>
                    )}
                  </td>
                  <td className="dim">{r.hostname}</td>
                  <td className="dim"><Since iso={r.created_at} /></td>
                  <td>
                    <div className="row">
                      {/* Opens the stored HTML. The server serves it with a
                          CSP that permits no script at all. */}
                      <a
                        href={`/api/v1/reports/${r.id}/view`}
                        target="_blank"
                        rel="noreferrer"
                      >
                        Open
                      </a>
                      <a
                        href={`/incidents/${r.incident_id}`}
                        onClick={(e) => {
                          e.preventDefault();
                          navigate(`/incidents/${r.incident_id}`);
                        }}
                      >
                        Incident
                      </a>
                      {!r.published_at && (
                        <Can
                          resource="reports"
                          verb="update"
                          label="Mark sent"
                          onClick={() => publish(r.id)}
                        />
                      )}
                      <Can
                        resource="reports"
                        verb="delete"
                        label="Delete"
                        onClick={() => remove(r.id)}
                      />
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <p className="faint" style={{ fontSize: 12, marginTop: 18 }}>
        Reports are snapshots. An incident keeps changing as a process respawns,
        so regenerating creates a new report rather than rewriting the one you
        already sent someone. Print to PDF from the opened report — the print
        stylesheet is built for it.
      </p>
    </>
  );
}

/**
 * Report controls for the incident detail page.
 *
 * Preview renders without storing, because generating a report is the moment a
 * client-facing document starts existing and it should not be the first time
 * anyone sees what it says.
 */
export function ReportPanel({ incidentId }: { incidentId: string }) {
  const [audience, setAudience] = useState<"engineer" | "client">("engineer");
  const [preview, setPreview] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  const { data, reload } = useApi<{ reports: ReportRow[] }>(
    `/reports?incident_id=${incidentId}`
  );

  async function showPreview(which: "engineer" | "client") {
    setAudience(which);
    setBusy(true);
    try {
      const res = await api<{ html: string; disagreement: string | null }>(
        `/incidents/${incidentId}/reports/preview?audience=${which}`
      );
      setPreview(res.html);
    } catch {
      toast({ kind: "error", title: "Could not render a preview" });
    } finally {
      setBusy(false);
    }
  }

  async function generate() {
    setBusy(true);
    try {
      const res = await api<{ id: string }>(
        `/incidents/${incidentId}/reports?audience=${audience}`,
        { method: "POST" }
      );
      toast({
        kind: "info",
        title: `${audience} report saved`,
        body: "Find it under Reports, or open it now.",
      });
      setPreview(null);
      reload();
      window.open(`/api/v1/reports/${res.id}/view`, "_blank", "noopener");
    } catch {
      toast({ kind: "error", title: "Could not generate the report" });
    } finally {
      setBusy(false);
    }
  }

  const existing = data?.reports ?? [];

  return (
    <div className="card mt">
      <div className="row" style={{ marginBottom: 10, flexWrap: "wrap" }}>
        <div className="label">Reports</div>
        <span className="spacer" />
        <button disabled={busy} onClick={() => showPreview("engineer")}>
          Preview engineer view
        </button>
        <button disabled={busy} onClick={() => showPreview("client")}>
          Preview client view
        </button>
      </div>

      <p className="dim" style={{ fontSize: 13, marginTop: 0 }}>
        Both views come from this one incident and its analysis. Severity is the
        rule score in both — the client view uses plainer language, never a
        softer conclusion.
      </p>

      {existing.length > 0 && (
        <div className="row" style={{ flexWrap: "wrap", marginBottom: 12 }}>
          {existing.map((r) => (
            <a
              key={r.id}
              href={`/api/v1/reports/${r.id}/view`}
              target="_blank"
              rel="noreferrer"
              className="pill neutral"
            >
              {r.audience} · <Since iso={r.created_at} />
            </a>
          ))}
        </div>
      )}

      {preview && (
        <>
          <div className="row" style={{ margin: "14px 0 8px" }}>
            <span className="pill info">{audience} preview</span>
            <span className="faint" style={{ fontSize: 12 }}>
              nothing saved yet
            </span>
            <span className="spacer" />
            <button onClick={() => setPreview(null)}>Close</button>
            <Can
              resource="reports"
              verb="create"
              label={busy ? "Saving…" : "Save this report"}
              className="primary"
              onClick={generate}
            />
          </div>
          {/*
            srcDoc + sandbox: the report contains strings an attacker wrote on
            a monitored server. It is escaped when rendered and served with a
            restrictive CSP, and this iframe is the third lock — a sandbox with
            no allow-scripts and no allow-same-origin cannot reach this page
            even if the other two were wrong.
          */}
          <iframe
            className="report-frame"
            title={`${audience} report preview`}
            srcDoc={preview}
            sandbox=""
          />
        </>
      )}
    </div>
  );
}
