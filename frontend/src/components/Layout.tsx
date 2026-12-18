import { Link, NavLink, Navigate, useLocation } from "react-router-dom";
import { ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { useAuth } from "../auth";
import PlatformWave, {
  buildWavePayload,
  prefersReducedMotion,
  readPendingWave,
  stashWave,
  type WavePayload,
} from "./PlatformWave";
import {
  applyPlatformTheme,
  getPlatform,
  otherPlatform,
  platformLabel,
  platformTitle,
  setPlatform,
  type Platform,
} from "../platform";

type NavItem = { to: string; label: string; perm: string; end?: boolean; platforms?: Platform[] };
type NavGroup = { title: string; items: NavItem[] };

const NAV_GROUPS: NavGroup[] = [
  {
    title: "Обзор",
    items: [{ to: "/", label: "Dashboard", perm: "hosts.read", end: true }],
  },
  {
    title: "Мониторинг",
    items: [
      { to: "/hosts", label: "Хосты", perm: "hosts.read" },
      { to: "/matrix", label: "Сводный режим", perm: "matrix.read" },
      { to: "/oac", label: "Приказы ОАЦ", perm: "analyses.read" },
      { to: "/clickhouse", label: "ClickHouse", perm: "upload.run" },
      { to: "/history", label: "История анализов", perm: "analyses.read" },
      { to: "/reports", label: "Отчёты", perm: "analyses.export" },
    ],
  },
  {
    title: "Конфигурация",
    items: [
      { to: "/baselines", label: "Baseline", perm: "baselines.read" },
      { to: "/events", label: "Каталог событий", perm: "catalog.read" },
    ],
  },
  {
    title: "Администрирование",
    items: [
      { to: "/admin/organizations", label: "Организации", perm: "org.read" },
      { to: "/admin/users", label: "Пользователи", perm: "org.members.read" },
      { to: "/admin/roles", label: "Роли", perm: "roles.read" },
      { to: "/admin/audit", label: "Аудит", perm: "audit.read" },
      { to: "/admin/settings", label: "Системные настройки", perm: "settings.read" },
      { to: "/admin/updates", label: "Обновления", perm: "updates.check" },
    ],
  },
];

const BREADCRUMB_LABELS: Record<string, string> = {
  "": "Dashboard",
  hosts: "Хосты",
  matrix: "Сводный режим",
  oac: "Приказы ОАЦ",
  clickhouse: "ClickHouse",
  history: "История анализов",
  reports: "Отчёты",
  baselines: "Baseline",
  events: "Каталог событий",
  analyses: "Анализ",
  admin: "Администрирование",
  organizations: "Организации",
  users: "Пользователи",
  roles: "Роли",
  audit: "Аудит",
  settings: "Настройки",
  updates: "Обновления",
};

function Breadcrumbs() {
  const { pathname } = useLocation();
  const segments = pathname.split("/").filter(Boolean);
  const crumbs = useMemo(() => {
    if (segments.length === 0) return [{ label: "Dashboard", to: "/" }];
    const items: { label: string; to: string }[] = [{ label: "Dashboard", to: "/" }];
    let path = "";
    for (const seg of segments) {
      path += `/${seg}`;
      const label = BREADCRUMB_LABELS[seg] || seg;
      items.push({ label, to: path });
    }
    return items;
  }, [segments]);

  return (
    <nav className="flex flex-wrap items-center gap-1 text-sm text-ink-600 dark:text-paper-300" aria-label="Навигация">
      {crumbs.map((crumb, i) => (
        <span key={crumb.to} className="flex items-center gap-1">
          {i > 0 && <span className="text-paper-300 dark:text-ink-600">/</span>}
          {i === crumbs.length - 1 ? (
            <span className="font-medium text-ink-950 dark:text-paper-50">{crumb.label}</span>
          ) : (
            <Link className="hover:text-accent" to={crumb.to}>
              {crumb.label}
            </Link>
          )}
        </span>
      ))}
    </nav>
  );
}

export default function Layout({ children }: { children: ReactNode }) {
  const { authMode, token, ready, organizations, orgId, setOrgId, user, role, logout, can } = useAuth();
  const [collapsed, setCollapsed] = useState(() => localStorage.getItem("leba-sidebar") === "collapsed");
  const [dark, setDark] = useState(() => localStorage.getItem("leba-theme") === "dark");
  const [platform, setPlatformState] = useState<Platform>(() => getPlatform());
  const [menuOpen, setMenuOpen] = useState(false);
  const [waveMode, setWaveMode] = useState<"idle" | "cover" | "reveal">("idle");
  const [wavePayload, setWavePayload] = useState<WavePayload | null>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const switchRef = useRef<HTMLButtonElement>(null);
  const switchingRef = useRef<false | "armed" | "done">(false);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    localStorage.setItem("leba-theme", dark ? "dark" : "light");
  }, [dark]);

  useEffect(() => {
    applyPlatformTheme(platform);
  }, [platform]);

  useEffect(() => {
    localStorage.setItem("leba-sidebar", collapsed ? "collapsed" : "expanded");
  }, [collapsed]);

  useEffect(() => {
    const pending = readPendingWave();
    if (!pending || prefersReducedMotion()) return;
    setWavePayload(pending);
    setWaveMode("reveal");
  }, []);

  useEffect(() => {
    function onDocClick(e: MouseEvent) {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) setMenuOpen(false);
    }
    document.addEventListener("click", onDocClick);
    return () => document.removeEventListener("click", onDocClick);
  }, []);

  function finishPlatformSwitch(next: Platform) {
    if (switchingRef.current === "done") return;
    switchingRef.current = "done";
    setPlatform(next);
    setPlatformState(next);
    window.location.assign("/");
  }

  function switchPlatform() {
    if (switchingRef.current) return;
    const next = otherPlatform(platform);
    const btn = switchRef.current;
    const rect = btn?.getBoundingClientRect();
    const x = rect ? rect.left + rect.width / 2 : window.innerWidth * 0.82;
    const y = rect ? rect.top + rect.height / 2 : 28;
    const payload = buildWavePayload(next, x, y);

    if (prefersReducedMotion()) {
      switchingRef.current = "armed";
      finishPlatformSwitch(next);
      return;
    }

    switchingRef.current = "armed";
    stashWave(payload);
    setWavePayload(payload);
    setWaveMode("cover");
    // Safety only — normal path is PlatformWave onCovered after rAF animation.
    window.setTimeout(() => finishPlatformSwitch(next), 2200);
  }

  const visibleGroups = useMemo(
    () =>
      NAV_GROUPS.map((group) => ({
        ...group,
        items: group.items.filter(
          (item) => can(item.perm) && (!item.platforms || item.platforms.includes(platform))
        ),
      })).filter((group) => group.items.length > 0),
    [can, platform]
  );

  if (!ready) {
    return (
      <div className="flex min-h-screen items-center justify-center text-sm text-ink-600">
        <div className="flex items-center gap-3 animate-fade-in">
          <img src="/logo-64.png" alt="" className="h-9 w-9 rounded-lg" />
          <span>Загрузка…</span>
        </div>
      </div>
    );
  }

  if (authMode !== "none" && !token) {
    return <Navigate to="/login" replace />;
  }

  const sidebarWidth = collapsed ? "w-[4.5rem]" : "w-64";

  return (
    <div className="min-h-screen">
      <PlatformWave
        mode={waveMode}
        payload={wavePayload}
        onCovered={() => {
          if (!wavePayload) return;
          finishPlatformSwitch(wavePayload.next);
        }}
        onRevealed={() => {
          setWaveMode("idle");
          setWavePayload(null);
        }}
      />
      <div className={`min-h-screen lg:grid ${collapsed ? "lg:grid-cols-[4.5rem_1fr]" : "lg:grid-cols-[16rem_1fr]"}`}>
        <aside
          className={`relative flex flex-col overflow-hidden border-b border-ink-700/80 bg-ink-900 text-paper-100 lg:border-b-0 lg:border-r lg:border-ink-800 ${sidebarWidth}`}
        >
          <div className="sidebar-glow pointer-events-none absolute inset-0" aria-hidden />
          <div className={`relative flex items-center gap-3 border-b border-white/5 p-3 ${collapsed ? "justify-center" : ""}`}>
            <Link to="/" className={`flex items-center gap-3 ${collapsed ? "" : "min-w-0"}`} title="Event Analyzer">
              <img
                src={collapsed ? "/logo-64.png" : "/logo-64.png"}
                alt="Event Analyzer"
                className={`rounded-xl shadow-soft ${collapsed ? "h-9 w-9" : "h-10 w-10"}`}
              />
              {!collapsed && (
                <div className="min-w-0">
                  <div className="text-lg font-extrabold tracking-tight text-white">Event Analyzer</div>
                  <div className="text-[10px] font-semibold uppercase tracking-[0.18em] text-accent-bright/80">
                    {platformLabel(platform)} · {platformTitle(platform)}
                  </div>
                </div>
              )}
            </Link>
          </div>

          <nav className="relative flex-1 space-y-5 overflow-y-auto p-2.5">
            {visibleGroups.map((group) => (
              <div key={group.title}>
                {!collapsed && (
                  <div className="mb-1.5 px-2.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-paper-300/50">
                    {group.title}
                  </div>
                )}
                <ul className="space-y-0.5">
                  {group.items.map((item) => (
                    <li key={item.to}>
                      <NavLink
                        to={item.to}
                        end={item.end}
                        title={collapsed ? item.label : undefined}
                        className={({ isActive }) =>
                          `nav-link ${
                            isActive
                              ? "nav-link-active"
                              : "text-paper-300/85 hover:bg-white/5 hover:text-white"
                          } ${collapsed ? "justify-center px-2 text-xs" : ""}`
                        }
                      >
                        {collapsed ? item.label.slice(0, 2) : item.label}
                      </NavLink>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </nav>

          <div className="relative border-t border-white/5 p-2.5">
            {!collapsed && user && (
              <div className="mb-2 truncate rounded-lg bg-white/5 px-2.5 py-2 text-xs text-paper-300">
                <div className="truncate font-medium text-paper-100">{user.email}</div>
                {role && <div className="mt-0.5 text-paper-300/60">{role}</div>}
              </div>
            )}
            <button
              type="button"
              className="btn-ghost w-full border-white/10 bg-transparent text-paper-200 hover:bg-white/5"
              onClick={() => setCollapsed((v) => !v)}
              title={collapsed ? "Развернуть меню" : "Свернуть меню"}
            >
              {collapsed ? "»" : "« Свернуть"}
            </button>
          </div>
        </aside>

        <div className="flex min-h-screen min-w-0 flex-col">
          <header className="sticky top-0 z-20 flex flex-wrap items-center justify-between gap-3 border-b border-paper-200/80 bg-white/75 px-4 py-3 backdrop-blur-xl dark:border-ink-700 dark:bg-ink-900/75 md:px-6">
            <Breadcrumbs />
            <div className="flex flex-wrap items-center gap-2">
              {organizations.length > 0 && (
                <label className="flex items-center gap-2 text-sm">
                  <span className="hidden text-ink-600 sm:inline dark:text-paper-300">Орг.</span>
                  <select
                    className="input max-w-[18rem] py-1.5 font-mono text-sm"
                    value={orgId || ""}
                    title="Организация (slug)"
                    onChange={(e) => {
                      setOrgId(e.target.value);
                      window.location.reload();
                    }}
                  >
                    {organizations.map((org) => (
                      <option key={org.id} value={org.id}>
                        {org.slug ? `${org.name} (${org.slug})` : org.name}
                      </option>
                    ))}
                  </select>
                </label>
              )}
              <button
                ref={switchRef}
                type="button"
                className="btn-primary py-1.5"
                onClick={switchPlatform}
                disabled={waveMode === "cover"}
                title={`Сейчас ${platformLabel(platform)} (${platformTitle(platform)})`}
              >
                Переход в {platformLabel(otherPlatform(platform))}
              </button>
              <button
                type="button"
                className="btn-ghost py-1.5"
                onClick={() => setDark((v) => !v)}
                title="Тема"
              >
                {dark ? "Светлая" : "Тёмная"}
              </button>
              {authMode !== "none" && user && (
                <div className="relative" ref={menuRef}>
                  <button
                    type="button"
                    className="btn-ghost max-w-[10rem] truncate py-1.5"
                    onClick={(e) => {
                      e.stopPropagation();
                      setMenuOpen((v) => !v);
                    }}
                  >
                    {user.email.split("@")[0]}
                  </button>
                  {menuOpen && (
                    <div className="absolute right-0 top-full z-30 mt-1 w-56 animate-fade-up rounded-xl border border-paper-200 bg-white p-2 shadow-lift dark:border-ink-700 dark:bg-ink-800">
                      <div className="border-b border-paper-200 px-2 pb-2 text-sm dark:border-ink-700">
                        <div className="font-medium">{user.email}</div>
                        <div className="text-xs text-ink-600 dark:text-paper-300">Роль: {role || "—"}</div>
                      </div>
                      <button type="button" className="btn-ghost mt-2 w-full justify-start" onClick={logout}>
                        Выйти
                      </button>
                    </div>
                  )}
                </div>
              )}
            </div>
          </header>
          <main className="flex-1 animate-fade-in p-4 md:p-6 lg:p-8">{children}</main>
        </div>
      </div>
    </div>
  );
}