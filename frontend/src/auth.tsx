import { createContext, ReactNode, useCallback, useContext, useEffect, useMemo, useState } from "react";

const TOKEN_KEY = "weba-token";
const ORG_KEY = "weba-org-id";

/** Mirrors backend ALL_PERMISSIONS — used when auth_mode is none */
const FULL_PERMISSIONS = [
  "hosts.read",
  "hosts.write",
  "hosts.delete",
  "upload.run",
  "analyses.read",
  "analyses.export",
  "matrix.read",
  "baselines.read",
  "baselines.write",
  "catalog.read",
  "catalog.write",
  "org.read",
  "org.write",
  "org.members.read",
  "org.members.write",
  "org.create",
  "settings.read",
  "settings.write",
  "updates.check",
  "updates.apply",
  "audit.read",
  "users.manage",
  "roles.read",
];

export type Org = { id: string; name: string; slug: string; role?: string };
type User = {
  id: string;
  email: string;
  full_name: string;
  is_superadmin: boolean;
  organizations: Org[];
};

type RefreshOpts = { token?: string | null; orgId?: string | null };

type AuthState = {
  token: string | null;
  orgId: string | null;
  user: User | null;
  organizations: Org[];
  role: string | null;
  permissions: string[];
  authMode: string;
  ready: boolean;
  can: (perm: string) => boolean;
  setSession: (
    token: string,
    user: User,
    orgId?: string,
    extras?: { role?: string | null; permissions?: string[] }
  ) => void;
  setOrgId: (orgId: string) => void;
  logout: () => void;
  refreshMe: (opts?: RefreshOpts) => Promise<void>;
};

const AuthContext = createContext<AuthState | null>(null);

async function rawApi<T>(path: string, init?: RequestInit, token?: string | null, orgId?: string | null): Promise<T> {
  const headers = new Headers(init?.headers || {});
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (orgId) headers.set("X-Org-Id", orgId);
  const response = await fetch(`/api${path}`, { ...init, headers });
  if (!response.ok) {
    let detail = response.statusText;
    try {
      const body = await response.json();
      detail = body.detail || JSON.stringify(body);
    } catch {
      /* ignore */
    }
    const error = new Error(typeof detail === "string" ? detail : JSON.stringify(detail)) as Error & { status?: number };
    error.status = response.status;
    throw error;
  }
  if (response.status === 204) return undefined as T;
  const type = response.headers.get("content-type") || "";
  if (type.includes("application/json")) return response.json();
  return response as unknown as T;
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [token, setToken] = useState<string | null>(() => localStorage.getItem(TOKEN_KEY));
  const [orgId, setOrgIdState] = useState<string | null>(() => localStorage.getItem(ORG_KEY));
  const [user, setUser] = useState<User | null>(null);
  const [organizations, setOrganizations] = useState<Org[]>([]);
  const [role, setRole] = useState<string | null>(null);
  const [permissions, setPermissions] = useState<string[]>([]);
  const [authMode, setAuthMode] = useState("local");
  const [ready, setReady] = useState(false);

  const setOrgId = useCallback((id: string) => {
    setOrgIdState(id);
    localStorage.setItem(ORG_KEY, id);
  }, []);

  const logout = useCallback(() => {
    localStorage.removeItem(TOKEN_KEY);
    setToken(null);
    setUser(null);
    setOrganizations([]);
    setRole(null);
    setPermissions([]);
  }, []);

  const applyMe = useCallback(
    (me: { user: User; organization?: Org; role?: string; permissions?: string[] }, orgsFallback?: Org[]) => {
      setUser(me.user);
      setRole(me.role ?? null);
      setPermissions(Array.isArray(me.permissions) ? me.permissions : []);
      const orgs = me.user?.organizations?.length ? me.user.organizations : orgsFallback || [];
      setOrganizations(orgs);
      const membershipIds = new Set(orgs.map((item) => item.id));
      const preferred = me.organization?.id;
      const stored = localStorage.getItem(ORG_KEY);
      let chosen = preferred || stored || orgs[0]?.id || null;
      if (chosen && membershipIds.size && !membershipIds.has(chosen)) {
        chosen = orgs[0]?.id || null;
      }
      if (chosen) {
        localStorage.setItem(ORG_KEY, chosen);
        setOrgIdState(chosen);
      }
    },
    []
  );

  const refreshMe = useCallback(
    async (opts?: RefreshOpts) => {
      const health = await rawApi<{ auth_mode?: string }>("/health");
      const mode = health.auth_mode || "local";
      setAuthMode(mode);

      const activeToken = opts && "token" in opts ? opts.token ?? null : token;
      let activeOrg = opts && "orgId" in opts ? opts.orgId ?? null : orgId;

      if (mode === "none") {
        const orgs = await rawApi<Org[]>("/orgs", undefined, null, activeOrg);
        setOrganizations(orgs);
        if (!activeOrg && orgs[0]?.id) setOrgId(orgs[0].id);
        setUser(null);
        setRole("owner");
        setPermissions(FULL_PERMISSIONS);
        setReady(true);
        return;
      }

      if (!activeToken) {
        setRole(null);
        setPermissions([]);
        setReady(true);
        return;
      }

      const loadMe = (orgHeader: string | null) =>
        rawApi<{
          user: User;
          organization?: Org;
          role?: string;
          permissions?: string[];
        }>("/auth/me", undefined, activeToken, orgHeader);

      try {
        let me;
        try {
          me = await loadMe(activeOrg);
        } catch (err: any) {
          // Stale X-Org-Id from another account → retry without org header.
          if (activeOrg && (err?.status === 403 || err?.status === 404)) {
            localStorage.removeItem(ORG_KEY);
            setOrgIdState(null);
            activeOrg = null;
            me = await loadMe(null);
          } else {
            throw err;
          }
        }
        applyMe(me);
      } catch {
        logout();
      } finally {
        setReady(true);
      }
    },
    [token, orgId, setOrgId, applyMe, logout]
  );

  const setSession = useCallback(
    (
      nextToken: string,
      nextUser: User,
      preferredOrg?: string,
      extras?: { role?: string | null; permissions?: string[] }
    ) => {
      localStorage.setItem(TOKEN_KEY, nextToken);
      setToken(nextToken);
      setUser(nextUser);
      const orgs = nextUser.organizations || [];
      setOrganizations(orgs);
      // Apply login payload immediately so RequirePerm does not flash "Нет доступа".
      if (extras?.role !== undefined) setRole(extras.role ?? null);
      if (Array.isArray(extras?.permissions)) setPermissions(extras.permissions);
      const membershipIds = new Set(orgs.map((item) => item.id));
      // Prefer explicit org from this login over a stale tenant id in localStorage.
      let chosen = preferredOrg || orgs[0]?.id || null;
      if (!chosen) {
        const stored = localStorage.getItem(ORG_KEY);
        if (stored && membershipIds.has(stored)) chosen = stored;
      }
      if (chosen && membershipIds.size && !membershipIds.has(chosen)) {
        chosen = orgs[0]?.id || null;
      }
      if (chosen) {
        localStorage.setItem(ORG_KEY, chosen);
        setOrgIdState(chosen);
      } else {
        localStorage.removeItem(ORG_KEY);
        setOrgIdState(null);
      }
    },
    []
  );

  const can = useCallback(
    (perm: string) => {
      if (authMode === "none") return true;
      return permissions.includes(perm);
    },
    [authMode, permissions]
  );

  useEffect(() => {
    refreshMe().catch(() => setReady(true));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const value = useMemo(
    () => ({
      token,
      orgId,
      user,
      organizations,
      role,
      permissions,
      authMode,
      ready,
      can,
      setSession,
      setOrgId,
      logout,
      refreshMe,
    }),
    [token, orgId, user, organizations, role, permissions, authMode, ready, can, setSession, setOrgId, logout, refreshMe]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth outside AuthProvider");
  return ctx;
}

export { rawApi };
