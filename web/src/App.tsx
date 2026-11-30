import { createContext, useCallback, useContext, useState } from "react";
import { ApiError, LiveProvider, api, navigate, useAuth, useLive, useRoute } from "./api";
import { Fleet } from "./pages/Fleet";
import { FleetMap } from "./pages/FleetMap";
import { ServerDetail } from "./pages/ServerDetail";
import { Events } from "./pages/Events";
import { Reports } from "./pages/Reports";
import { Knowledge } from "./pages/Knowledge";
import { Incidents, IncidentDetail } from "./pages/Incidents";
import { Settings } from "./pages/Settings";
import { Users, Activate } from "./pages/Users";
import { Jobs } from "./components/ActionsPanel";
import { Investigate } from "./pages/Investigate";
import { Timeline } from "./pages/Timeline";
import { Cases, CaseDetail } from "./pages/Cases";
import { Configs } from "./pages/Configs";

// ---------------------------------------------------------------------------
// toasts
// ---------------------------------------------------------------------------

interface Toast {
  id: number;
  title: string;
  body?: string;
  kind: "warn" | "error" | "info";
}

const ToastCtx = createContext<(t: Omit<Toast, "id">) => void>(() => {});
export const useToast = () => useContext(ToastCtx);

function ToastHost({ children }: { children: any }) {
  const [toasts, setToasts] = useState<Toast[]>([]);

  const push = useCallback((t: Omit<Toast, "id">) => {
    const id = Date.now() + Math.random();
    setToasts((prev) => [...prev, { ...t, id }]);
    setTimeout(() => setToasts((prev) => prev.filter((x) => x.id !== id)), 6000);
  }, []);

  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="toasts">
        {toasts.map((t) => (
          <div key={t.id} className={`toast ${t.kind}`} onClick={() =>
            setToasts((prev) => prev.filter((x) => x.id !== t.id))
          }>
            <div className="t-title">{t.title}</div>
            {t.body && <div className="t-body">{t.body}</div>}
          </div>
        ))}
      </div>
    </ToastCtx.Provider>
  );
}

// ---------------------------------------------------------------------------
// permission-gated control
// ---------------------------------------------------------------------------

/**
 * Renders the button whether or not the user may use it, with a lock when they
 * may not. Hiding features means people cannot discover what exists or ask for
 * access; showing a locked one names the exact grant to request.
 *
 * No request is fired when we already know it is denied. The server enforces
 * independently and logs real 403s, because anyone reaching a denied endpoint
 * outside this UI is precisely who belongs in the audit log.
 */
export function Can({
  resource,
  verb,
  serverId,
  label,
  onClick,
  className = "",
}: {
  resource: string;
  verb: string;
  serverId?: string | null;
  label: string;
  onClick?: () => void;
  className?: string;
}) {
  const { can } = useAuth();
  const toast = useToast();
  const allowed = can(resource, verb, serverId);

  if (allowed) {
    return (
      <button className={className} onClick={onClick}>
        {label}
      </button>
    );
  }
  return (
    <button
      className={`locked ${className}`}
      onClick={(e) => {
        e.preventDefault();
        toast({
          kind: "warn",
          title: `No permission to ${verb.replace(/_/g, " ")} ${resource.replace(/_/g, " ")}`,
          body: `Ask a superadmin to grant ${resource}:${verb}${serverId ? " on this server" : ""}.`,
        });
      }}
    >
      🔒 {label}
    </button>
  );
}

// ---------------------------------------------------------------------------
// login
// ---------------------------------------------------------------------------

function Login() {
  const { refresh } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  async function submit() {
    setBusy(true);
    setErr(null);
    try {
      await api("/auth/login", {
        method: "POST",
        body: JSON.stringify({ email, password, totp_code: code }),
      });
      refresh();
    } catch (e) {
      const ae = e as ApiError;
      setErr(
        ae.status === 429
          ? "Too many attempts. Wait five minutes."
          : "Invalid credentials."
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
          <span>incident response</span>
        </div>
        <div className="card">
          {err && <div className="notice bad" style={{ marginBottom: 14 }}>{err}</div>}
          <div className="field">
            <label>Email</label>
            <input
              type="email"
              value={email}
              autoComplete="username"
              onChange={(e) => setEmail(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && submit()}
            />
          </div>
          <div className="field">
            <label>Password</label>
            <input
              type="password"
              value={password}
              autoComplete="current-password"
              onChange={(e) => setPassword(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && submit()}
            />
          </div>
          <div className="field">
            <label>Authenticator code</label>
            <input
              inputMode="numeric"
              value={code}
              autoComplete="one-time-code"
              placeholder="000000"
              onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
              onKeyDown={(e) => e.key === "Enter" && submit()}
            />
          </div>
          <button
            className="primary"
            style={{ width: "100%" }}
            disabled={busy || !email || !password || code.length < 6}
            onClick={submit}
          >
            {busy ? "Checking…" : "Sign in"}
          </button>
        </div>
        <p className="faint" style={{ textAlign: "center", fontSize: 12, marginTop: 16 }}>
          This console controls a server fleet. MFA is not optional.
        </p>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// shell
// ---------------------------------------------------------------------------

function NavLink({
  to,
  children,
  pending,
}: {
  to: string;
  children: any;
  pending?: string;
}) {
  const path = useRoute();
  const active = path === to || (to !== "/" && path.startsWith(to));
  return (
    <a
      href={to}
      className={`${active ? "active" : ""} ${pending ? "pending" : ""}`}
      onClick={(e) => {
        e.preventDefault();
        navigate(to);
      }}
    >
      <span>{children}</span>
      {pending && <span className="pill neutral">{pending}</span>}
    </a>
  );
}

/**
 * Whether the console is actually current.
 *
 * Without this the dashboard's failure mode is silence: it renders whatever it
 * fetched on mount and looks exactly the same whether that was two seconds or
 * two hours ago. For a console watching a live compromise, "I am not receiving
 * updates" is information the operator needs, not an implementation detail.
 */
function LiveIndicator() {
  const live = useLive();
  return (
    <div className="live-dot-row" title={
      live.connected
        ? "Receiving live updates from the control plane."
        : "Not receiving updates. Reconnecting — the page may be showing stale data."
    }>
      <span className={`live-dot ${live.connected ? "on" : "off"}`} />
      <span className="faint">
        {live.connected ? "live" : "reconnecting…"}
      </span>
      {live.connected && live.open_incidents > 0 && (
        <>
          <span className="spacer" />
          <span className="pill bad">{live.open_incidents} open</span>
        </>
      )}
    </div>
  );
}

function Shell() {
  const { me, logout } = useAuth();
  const path = useRoute();

  let page;
  if (path === "/" || path === "/map") page = <FleetMap />;
  else if (path === "/fleet") page = <Fleet />;
  else if (path.startsWith("/servers/")) page = <ServerDetail id={path.split("/")[2]} />;
  else if (path === "/events") page = <Events />;
  else if (path === "/investigate") page = <Investigate />;
  else if (path === "/timeline") page = <Timeline />;
  else if (path === "/config") page = <Configs />;
  else if (path === "/cases") page = <Cases />;
  else if (path.startsWith("/cases/")) page = <CaseDetail id={path.split("/")[2]} />;
  else if (path === "/incidents") page = <Incidents />;
  else if (path.startsWith("/incidents/")) page = <IncidentDetail id={path.split("/")[2]} />;
  else if (path === "/reports") page = <Reports />;
  else if (path === "/knowledge") page = <Knowledge />;
  else if (path === "/settings") page = <Settings />;
  else if (path === "/users") page = <Users />;
  else if (path === "/actions") page = <Jobs />;
  else
    page = (
      <div className="empty">
        <h3>Not found</h3>
        <p>
          Nothing lives at <code>{path}</code>.
        </p>
      </div>
    );

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <h1>CYGNUS</h1>
          <span>incident response</span>
        </div>
        <nav className="nav">
          <div className="nav-section">Monitor</div>
          <NavLink to="/map">Fleet map</NavLink>
          <NavLink to="/fleet">Fleet</NavLink>
          <NavLink to="/events">Events</NavLink>

          <div className="nav-section">Investigate</div>
          {/* First in this group because it is where an investigation starts:
              a value, not a host. The order of these three is the order the
              work actually happens in -- find the value, see it everywhere,
              then put the pieces in one order. */}
          <NavLink to="/investigate">Investigate</NavLink>
          <NavLink to="/timeline">Timeline</NavLink>
          <NavLink to="/cases">Cases</NavLink>
          <NavLink to="/config">Configuration</NavLink>

          <div className="nav-section">Analysis</div>
          <NavLink to="/incidents">Incidents</NavLink>
          <NavLink to="/knowledge">Knowledge base</NavLink>
          <NavLink to="/reports">Reports</NavLink>

          <div className="nav-section">Respond</div>
          <NavLink to="/actions">Actions</NavLink>

          <div className="nav-section">Admin</div>
          {me?.role === "superadmin" && <NavLink to="/users">Users</NavLink>}
          <NavLink to="/settings">Settings</NavLink>
        </nav>
        <div className="sidebar-foot">
          <LiveIndicator />
          <div className="trunc" title={me?.email}>{me?.email}</div>
          <div className="row" style={{ marginTop: 6 }}>
            <span className={`pill ${me?.role === "superadmin" ? "info" : "neutral"}`}>
              {me?.role}
            </span>
            <span className="spacer" />
            <a href="#" onClick={(e) => { e.preventDefault(); logout(); }}>
              Sign out
            </a>
          </div>
        </div>
      </aside>
      <main className="main">{page}</main>
    </div>
  );
}

export default function App() {
  const { me, loading } = useAuth();

  // Reached from an invite link by someone who has no account yet, so it sits
  // outside the authenticated shell entirely.
  if (window.location.pathname === "/activate") return <ToastHost><Activate /></ToastHost>;

  if (loading)
    return (
      <div className="login-wrap">
        <span className="faint">Loading…</span>
      </div>
    );
  return (
    <ToastHost>
      {me ? (
        <LiveProvider>
          <Shell />
        </LiveProvider>
      ) : (
        <Login />
      )}
    </ToastHost>
  );
}
