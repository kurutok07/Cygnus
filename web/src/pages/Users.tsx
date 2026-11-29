import { useState } from "react";
import { Server, api, useApi } from "../api";
import { ErrorBox, Loading, Since } from "../components/bits";
import { useToast } from "../App";

interface Permission {
  resource: string;
  verb: string;
  server_id: string | null;
}

interface User {
  id: string;
  email: string;
  role: string;
  totp_enabled: boolean;
  activated: boolean;
  disabled: boolean;
  invite_pending: boolean;
  invite_expired: boolean;
  invited_by: string | null;
  created_at: string;
  last_login_at: string | null;
  permissions: Permission[];
}

interface UsersResponse {
  implemented: boolean;
  resources: string[];
  verbs: string[];
  approval_verbs: string[];
  users: User[];
}

/**
 * The permission grid.
 *
 * Every cell is a real grant that the database enforces on every request.
 * Scope matters as much as the verb: a grant with no server attached applies
 * to the whole fleet, which for a console holding several clients' servers is
 * usually not what anyone means.
 */
function PermissionGrid({
  user,
  meta,
  servers,
  onChanged,
}: {
  user: User;
  meta: UsersResponse;
  servers: Server[];
  onChanged: () => void;
}) {
  const [scope, setScope] = useState<string>("");     // "" = all servers
  const [busy, setBusy] = useState<string | null>(null);
  const toast = useToast();

  const held = new Set(
    user.permissions.map((p) => `${p.resource}:${p.verb}:${p.server_id ?? ""}`)
  );

  async function toggle(resource: string, verb: string, granted: boolean) {
    const cell = `${resource}:${verb}`;
    setBusy(cell);
    try {
      await api(`/users/${user.id}/permissions`, {
        method: "POST",
        body: JSON.stringify({
          resource,
          verb,
          server_id: scope || null,
          granted,
        }),
      });
      onChanged();
    } catch (e: any) {
      const detail = e?.body?.detail;
      toast({
        kind: "error",
        title: "Could not change that permission",
        body: typeof detail === "string" ? detail : undefined,
      });
    } finally {
      setBusy(null);
    }
  }

  if (user.role === "superadmin") {
    return (
      <div className="notice" style={{ marginTop: 12 }}>
        <strong>Superadmin</strong>
        <div className="dim" style={{ marginTop: 4 }}>
          Holds everything implicitly. Creating users, granting permissions,
          rotating agent credentials and managing providers are superadmin-only
          and deliberately not expressible as grants — an account that can
          grant permissions can grant itself anything.
        </div>
      </div>
    );
  }

  return (
    <div style={{ marginTop: 14 }}>
      <div className="filters">
        <div style={{ minWidth: 260 }}>
          <label>Grants apply to</label>
          <select value={scope} onChange={(e) => setScope(e.target.value)}>
            <option value="">every server (fleet-wide)</option>
            {servers.map((s) => (
              <option key={s.id} value={s.id}>{s.hostname}</option>
            ))}
          </select>
        </div>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Resource</th>
              {meta.verbs.map((v) => (
                <th key={v} style={{ textAlign: "center" }}>
                  {v.replace("approve_", "approve ")}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {meta.resources.map((r) => (
              <tr key={r}>
                <td className="mono">{r}</td>
                {meta.verbs.map((v) => {
                  // The database CHECK says the same thing; this only avoids
                  // offering a click that is guaranteed to fail.
                  const na =
                    meta.approval_verbs.includes(v) && r !== "action_jobs";
                  const scoped = held.has(`${r}:${v}:${scope}`);
                  const fleetWide = held.has(`${r}:${v}:`);
                  const on = scoped || (scope !== "" && fleetWide);
                  return (
                    <td key={v} style={{ textAlign: "center" }}>
                      {na ? (
                        <span className="faint">–</span>
                      ) : (
                        <input
                          type="checkbox"
                          checked={on}
                          disabled={
                            busy === `${r}:${v}` ||
                            (scope !== "" && fleetWide && !scoped)
                          }
                          title={
                            scope !== "" && fleetWide && !scoped
                              ? "Granted fleet-wide. Revoke it there to scope it per server."
                              : undefined
                          }
                          onChange={(e) => toggle(r, v, e.target.checked)}
                        />
                      )}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <p className="faint" style={{ fontSize: 12, marginTop: 10 }}>
        A fleet-wide grant shows as checked and locked for every individual
        server, because it already covers them. Approval verbs apply only to
        action jobs, and destructive approval additionally requires MFA on the
        approving account — enforced by a database trigger, not by this page.
      </p>
    </div>
  );
}

export function Users() {
  const { data, error, loading, reload } = useApi<UsersResponse>("/users");
  const { data: serverData } = useApi<Server[]>("/servers");
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("member");
  const [invite, setInvite] = useState<{ email: string; path: string } | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const toast = useToast();

  if (loading) return <Loading />;
  if (error) return <ErrorBox error={error} />;

  const servers = serverData ?? [];

  async function sendInvite() {
    setBusy(true);
    try {
      const res = await api<{ email: string; invite_path: string }>(
        "/users/invite",
        { method: "POST", body: JSON.stringify({ email, role }) }
      );
      setInvite({ email: res.email, path: res.invite_path });
      setEmail("");
      reload();
    } catch (e: any) {
      const detail = e?.body?.detail;
      toast({
        kind: "error",
        title: "Could not create that invite",
        body: typeof detail === "string" ? detail : undefined,
      });
    } finally {
      setBusy(false);
    }
  }

  async function reinvite(u: User) {
    try {
      const res = await api<{ invite_path: string }>(
        `/users/${u.id}/reinvite`, { method: "POST" }
      );
      setInvite({ email: u.email, path: res.invite_path });
    } catch {
      toast({ kind: "error", title: "Could not reissue that invite" });
    }
  }

  async function setDisabled(u: User, disabled: boolean) {
    try {
      await api(`/users/${u.id}/${disabled ? "disable" : "enable"}`, {
        method: "POST",
      });
      toast({
        kind: "info",
        title: disabled ? `${u.email} disabled` : `${u.email} enabled`,
        body: disabled ? "Their sessions were revoked immediately." : undefined,
      });
      reload();
    } catch (e: any) {
      const detail = e?.body?.detail;
      toast({
        kind: "error",
        title: "Could not change that account",
        body: typeof detail === "string" ? detail : undefined,
      });
    }
  }

  const link = invite ? `${window.location.origin}${invite.path}` : "";

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Users</h2>
          <p>Who can sign in, and what they are allowed to do.</p>
        </div>
      </div>

      {invite && (
        <div className="notice" style={{ marginBottom: 18 }}>
          <strong>Invite link for {invite.email}</strong>
          <p className="dim" style={{ fontSize: 13, margin: "6px 0" }}>
            Shown once and not recoverable — only its hash is stored, so a
            database dump does not hand anyone a working invite. Send it over a
            channel you trust: whoever holds it sets this account's password.
            It expires in 48 hours.
          </p>
          <div className="field">
            <input readOnly value={link} onFocus={(e) => e.target.select()} />
          </div>
          <div className="row">
            <button
              onClick={() => {
                navigator.clipboard?.writeText(link);
                toast({ kind: "info", title: "Link copied" });
              }}
            >
              Copy link
            </button>
            <button onClick={() => setInvite(null)}>Done</button>
          </div>
        </div>
      )}

      <div className="card" style={{ marginBottom: 18 }}>
        <div className="label" style={{ marginBottom: 12 }}>Invite someone</div>
        <div className="filters">
          <div style={{ flex: 1, minWidth: 240 }}>
            <label>Email</label>
            <input
              type="email"
              value={email}
              placeholder="colleague@example.com"
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>
          <div>
            <label>Role</label>
            <select value={role} onChange={(e) => setRole(e.target.value)}>
              <option value="member">member</option>
              <option value="superadmin">superadmin</option>
            </select>
          </div>
        </div>
        <button
          className="primary"
          disabled={busy || !email.includes("@")}
          onClick={sendInvite}
        >
          {busy ? "Creating…" : "Create invite link"}
        </button>
        <p className="faint" style={{ fontSize: 12, marginTop: 10, marginBottom: 0 }}>
          You never set another person's password. They choose their own and
          enrol an authenticator before the account activates — which is what
          makes "this user approved that action" mean anything in the audit log.
          New accounts start able to read everything and change nothing.
        </p>
      </div>

      {(data?.users ?? []).map((u) => (
        <div className="card" key={u.id} style={{ marginBottom: 12 }}>
          <div
            className="row"
            style={{ cursor: "pointer", flexWrap: "wrap" }}
            onClick={() => setOpen(open === u.id ? null : u.id)}
          >
            <strong>{u.email}</strong>
            <span className={`pill ${u.role === "superadmin" ? "info" : "neutral"}`}>
              {u.role}
            </span>
            {u.disabled && <span className="pill bad">disabled</span>}
            {u.invite_pending && <span className="pill warn">invite pending</span>}
            {u.invite_expired && !u.activated && (
              <span className="pill bad">invite expired</span>
            )}
            {u.activated && u.totp_enabled && <span className="pill ok">MFA</span>}
            <span className="spacer" />
            <span className="faint" style={{ fontSize: 12 }}>
              {u.last_login_at ? <>last seen <Since iso={u.last_login_at} /></> : "never signed in"}
            </span>
          </div>

          {open === u.id && data && (
            <>
              <div className="row" style={{ marginTop: 12, flexWrap: "wrap" }}>
                {!u.activated && (
                  <button onClick={() => reinvite(u)}>Reissue invite link</button>
                )}
                {u.disabled ? (
                  <button onClick={() => setDisabled(u, false)}>Enable</button>
                ) : (
                  <button onClick={() => setDisabled(u, true)}>Disable</button>
                )}
                {u.invited_by && (
                  <span className="faint" style={{ fontSize: 12 }}>
                    invited by {u.invited_by}
                  </span>
                )}
              </div>

              <PermissionGrid
                user={u}
                meta={data}
                servers={servers}
                onChanged={reload}
              />
            </>
          )}
        </div>
      ))}
    </>
  );
}

/**
 * Activation, reached from an invite link. No session exists yet — the token
 * in the URL is the credential, and it is single-use and expiring.
 */
export function Activate() {
  const token = new URLSearchParams(window.location.search).get("token") || "";
  const [started, setStarted] = useState<{
    email: string;
    totp_secret: string;
    totp_uri: string;
  } | null>(null);
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [code, setCode] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);

  async function begin() {
    setBusy(true);
    setErr(null);
    try {
      setStarted(
        await api(`/auth/activate/start?token=${encodeURIComponent(token)}`, {
          method: "POST",
        })
      );
    } catch (e: any) {
      setErr(
        typeof e?.body?.detail === "string"
          ? e.body.detail
          : "That invite link is not valid."
      );
    } finally {
      setBusy(false);
    }
  }

  async function finish() {
    setBusy(true);
    setErr(null);
    try {
      await api("/auth/activate", {
        method: "POST",
        body: JSON.stringify({ token, password, totp_code: code }),
      });
      setDone(true);
    } catch (e: any) {
      setErr(
        typeof e?.body?.detail === "string"
          ? e.body.detail
          : "Could not activate this account."
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-wrap">
      <div className="login-box">
        <div className="brand">
          <h1>CYGNUS</h1>
          <span>set up your account</span>
        </div>

        <div className="card">
          {err && <div className="notice bad" style={{ marginBottom: 14 }}>{err}</div>}

          {done ? (
            <>
              <p>Your account is ready.</p>
              <button
                className="primary"
                style={{ width: "100%" }}
                onClick={() => (window.location.href = "/")}
              >
                Sign in
              </button>
            </>
          ) : !token ? (
            <p className="dim">
              This page needs an invite link. Ask whoever invited you to reissue
              one.
            </p>
          ) : !started ? (
            <>
              <p className="dim" style={{ fontSize: 13 }}>
                You'll choose a password and enrol an authenticator app. This
                console controls a server fleet, so MFA is not optional.
              </p>
              <button
                className="primary"
                style={{ width: "100%" }}
                disabled={busy}
                onClick={begin}
              >
                {busy ? "Checking…" : "Begin"}
              </button>
            </>
          ) : (
            <>
              <p className="dim" style={{ fontSize: 13, marginTop: 0 }}>
                Setting up <strong>{started.email}</strong>
              </p>

              <div className="field">
                <label>Add this secret to your authenticator</label>
                <input
                  readOnly
                  className="mono"
                  value={started.totp_secret}
                  onFocus={(e) => e.target.select()}
                />
                <span className="faint" style={{ fontSize: 11 }}>
                  It is not stored anywhere you can read it back. Add it before
                  continuing.
                </span>
              </div>

              <div className="field">
                <label>Choose a password (at least 12 characters)</label>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
              </div>

              <div className="field">
                <label>Confirm password</label>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={confirm}
                  onChange={(e) => setConfirm(e.target.value)}
                />
              </div>

              <div className="field">
                <label>Code from your authenticator</label>
                <input
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  placeholder="000000"
                  value={code}
                  onChange={(e) =>
                    setCode(e.target.value.replace(/\D/g, "").slice(0, 6))
                  }
                />
              </div>

              {password && confirm && password !== confirm && (
                <div className="notice bad" style={{ marginBottom: 12 }}>
                  Those passwords don't match.
                </div>
              )}

              <button
                className="primary"
                style={{ width: "100%" }}
                disabled={
                  busy ||
                  password.length < 12 ||
                  password !== confirm ||
                  code.length < 6
                }
                onClick={finish}
              >
                {busy ? "Activating…" : "Activate account"}
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
