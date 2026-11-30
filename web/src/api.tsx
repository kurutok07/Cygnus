/**
 * API client and app-wide state.
 *
 * No token handling here on purpose. The session is an httpOnly cookie the
 * browser sends automatically and no script can read, so an XSS in the report
 * viewer cannot lift it. `credentials: "same-origin"` is what carries it.
 */
import { createContext, useCallback, useContext, useEffect, useState } from "react";

export class ApiError extends Error {
  status: number;
  body: any;
  constructor(status: number, body: any) {
    super(typeof body?.detail === "string" ? body.detail : `HTTP ${status}`);
    this.status = status;
    this.body = body;
  }
}

export async function api<T = any>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`/api/v1${path}`, {
    credentials: "same-origin",
    headers: { "content-type": "application/json", ...(init?.headers || {}) },
    ...init,
  });
  const text = await res.text();
  const body = text ? JSON.parse(text) : null;
  if (!res.ok) throw new ApiError(res.status, body);
  return body as T;
}

/** Fetch-on-mount with loading and error state. Deliberately small. */
export function useApi<T>(path: string | null, deps: any[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(!!path);

  const reload = useCallback(() => {
    if (!path) return;
    setLoading(true);
    api<T>(path)
      .then((d) => {
        setData(d);
        setError(null);
      })
      .catch((e) => setError(e))
      .finally(() => setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, ...deps]);

  useEffect(reload, [reload]);
  return { data, error, loading, reload };
}

// ---------------------------------------------------------------------------
// types
// ---------------------------------------------------------------------------

export interface Me {
  id: string;
  email: string;
  role: string;
  totp_enabled: boolean;
  permissions: { resource: string; verb: string; server_id: string | null }[];
}

export interface Server {
  id: string;
  hostname: string;
  display_name: string | null;
  os_family: string;
  os_version: string | null;
  agent_version: string | null;
  status: string;
  trust: string;
  last_seen_at: string | null;
  observation_until: string | null;
  event_count: number;
  silent: boolean;
}

export interface EventRow {
  id: number;
  server_id: string;
  hostname: string;
  event_type: string;
  observed_at: string;
  subject: string;
  payload: Record<string, any>;
}

// ---------------------------------------------------------------------------
// live updates
// ---------------------------------------------------------------------------

/**
 * Watermarks pushed by /api/v1/stream.
 *
 * The stream never sends content, only markers saying something moved. Pages
 * pass the relevant watermark into useApi's dependency list and re-fetch
 * through the normal permission-checked endpoints, so a live update can never
 * show a row the caller could not already read.
 *
 * `connected` exists because a console that watches a live compromise must not
 * present stale data as current. When the stream drops, the shell says so.
 */
export interface Live {
  open_incidents: number;
  incidents_at: string | null;
  analyses_at: string | null;
  reports_at: string | null;
  max_event: number;
  servers_at: string | null;
  connected: boolean;
}

const EMPTY_LIVE: Live = {
  open_incidents: 0,
  incidents_at: null,
  analyses_at: null,
  reports_at: null,
  max_event: 0,
  servers_at: null,
  connected: false,
};

const LiveCtx = createContext<Live>(EMPTY_LIVE);
export const useLive = () => useContext(LiveCtx);

export function LiveProvider({ children }: { children: any }) {
  const [live, setLive] = useState<Live>(EMPTY_LIVE);

  useEffect(() => {
    // EventSource sends the session cookie natively on a same-origin request.
    // That is the whole reason this is SSE and not a WebSocket: the cookie is
    // httpOnly and no script — including this one — can read it.
    const es = new EventSource("/api/v1/stream", { withCredentials: true });

    es.addEventListener("tick", (e: MessageEvent) => {
      try {
        setLive({ ...JSON.parse(e.data), connected: true });
      } catch {
        /* a malformed frame is not worth tearing the stream down for */
      }
    });
    es.addEventListener("open", () =>
      setLive((prev) => ({ ...prev, connected: true }))
    );
    // The server recycles the connection periodically; EventSource reconnects
    // by itself, so an error is "reconnecting", not "broken".
    es.onerror = () => setLive((prev) => ({ ...prev, connected: false }));

    return () => es.close();
  }, []);

  return <LiveCtx.Provider value={live}>{children}</LiveCtx.Provider>;
}

// ---------------------------------------------------------------------------
// auth context
// ---------------------------------------------------------------------------

interface AuthState {
  me: Me | null;
  loading: boolean;
  refresh: () => void;
  logout: () => Promise<void>;
  can: (resource: string, verb: string, serverId?: string | null) => boolean;
}

const AuthCtx = createContext<AuthState>(null as any);
export const useAuth = () => useContext(AuthCtx);

export function AuthProvider({ children }: { children: any }) {
  const [me, setMe] = useState<Me | null>(null);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(() => {
    setLoading(true);
    api<Me>("/me")
      .then(setMe)
      .catch(() => setMe(null))
      .finally(() => setLoading(false));
  }, []);

  useEffect(refresh, [refresh]);

  const logout = useCallback(async () => {
    await api("/auth/logout", { method: "POST" }).catch(() => {});
    setMe(null);
  }, []);

  /**
   * Mirrors has_permission() on the server, and is only ever a UI hint. The
   * server checks independently on every request, because anything the browser
   * decides is a suggestion.
   */
  const can = useCallback(
    (resource: string, verb: string, serverId?: string | null) => {
      if (!me) return false;
      if (me.role === "superadmin") return true;
      return me.permissions.some(
        (p) =>
          p.resource === resource &&
          p.verb === verb &&
          (p.server_id === null || p.server_id === serverId)
      );
    },
    [me]
  );

  return (
    <AuthCtx.Provider value={{ me, loading, refresh, logout, can }}>
      {children}
    </AuthCtx.Provider>
  );
}

// ---------------------------------------------------------------------------
// router
// ---------------------------------------------------------------------------
// Seven routes do not justify a routing library. This is the History API with
// a subscription.

export function useRoute() {
  const [path, setPath] = useState(window.location.pathname);

  useEffect(() => {
    const onPop = () => setPath(window.location.pathname);
    window.addEventListener("popstate", onPop);
    window.addEventListener("cygnus:navigate", onPop as any);
    return () => {
      window.removeEventListener("popstate", onPop);
      window.removeEventListener("cygnus:navigate", onPop as any);
    };
  }, []);

  return path;
}

export function navigate(to: string) {
  // Compared against pathname AND search, not pathname alone.
  //
  // The investigation pages carry their subject in the query string --
  // /investigate?entity_type=path&value=/var/www/.x -- because a path in a
  // path segment needs double-encoding and is unreadable in a link somebody
  // pastes into a ticket. With the old comparison, navigating from
  // /incidents?bucket=open back to /incidents was a no-op, so a filter could
  // not be cleared.
  if (window.location.pathname + window.location.search === to) return;
  window.history.pushState({}, "", to);
  window.dispatchEvent(new Event("cygnus:navigate"));
}

/**
 * The query string, as a URLSearchParams that re-renders when it changes.
 *
 * useRoute tracks pathname only, so a page whose subject lives in the query
 * string would not re-render when the subject changed: setPath would be
 * handed the same value and React would correctly bail out. Deliberately a
 * second hook rather than widening useRoute, whose return value every
 * NavLink's active state is computed from.
 */
export function useSearch() {
  const [search, setSearch] = useState(window.location.search);

  useEffect(() => {
    const onPop = () => setSearch(window.location.search);
    window.addEventListener("popstate", onPop);
    window.addEventListener("cygnus:navigate", onPop as any);
    return () => {
      window.removeEventListener("popstate", onPop);
      window.removeEventListener("cygnus:navigate", onPop as any);
    };
  }, []);

  return new URLSearchParams(search);
}

// ---------------------------------------------------------------------------
// formatting
// ---------------------------------------------------------------------------

export function ago(iso: string | null): string {
  if (!iso) return "never";
  const s = Math.floor((Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 0) return "in the future";
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

export function num(n: number): string {
  return n.toLocaleString();
}
