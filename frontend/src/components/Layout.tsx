import { Link, NavLink, Navigate } from "react-router-dom";
import { ReactNode, useEffect, useState } from "react";
import { useAuth } from "../auth";

const links = [
  ["/", "Dashboard"],
  ["/hosts", "Хосты"],
  ["/matrix", "Сводный режим"],
  ["/upload", "Загрузка CSV"],
  ["/history", "История анализов"],
  ["/baselines", "Baseline"],
  ["/events", "Каталог событий"],
  ["/reports", "Отчёты"],
  ["/settings", "Настройки"],
];

export default function Layout({ children }: { children: ReactNode }) {
  const { authMode, token, ready, organizations, orgId, setOrgId, user, logout } = useAuth();
  const [dark, setDark] = useState(() => localStorage.getItem("weba-theme") === "dark");

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    localStorage.setItem("weba-theme", dark ? "dark" : "light");
  }, [dark]);

  if (!ready) {
    return <div className="p-8 text-sm text-slate-500">Загрузка…</div>;
  }

  if (authMode !== "none" && !token) {
    return <Navigate to="/login" replace />;
  }

  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[240px_1fr]">
      <aside className="border-b border-paper-200 bg-[linear-gradient(180deg,#f5f3ef_0%,#e8ece8_100%)] p-4 dark:border-ink-700 dark:bg-[linear-gradient(180deg,#151b23_0%,#0f1419_100%)] lg:border-b-0 lg:border-r">
        <Link to="/" className="mb-6 block">
          <div className="text-xs uppercase tracking-[0.2em] text-slate-500">SOC Tooling</div>
          <div className="text-lg font-semibold leading-tight">WEBA</div>
          <div className="text-sm text-slate-600 dark:text-slate-400">Event Baseline Analyzer</div>
        </Link>
        {organizations.length > 0 && (
          <label className="mb-4 block text-xs text-slate-500">
            Организация
            <select
              className="input mt-1 text-sm"
              value={orgId || ""}
              onChange={(e) => {
                setOrgId(e.target.value);
                window.location.reload();
              }}
            >
              {organizations.map((org) => (
                <option key={org.id} value={org.id}>
                  {org.name}
                </option>
              ))}
            </select>
          </label>
        )}
        <nav className="flex flex-wrap gap-2 lg:flex-col">
          {links.map(([to, label]) => (
            <NavLink
              key={to}
              to={to}
              end={to === "/"}
              className={({ isActive }) =>
                `rounded-md px-3 py-2 text-sm ${isActive ? "bg-ink-900 text-white dark:bg-accent" : "hover:bg-white/70 dark:hover:bg-ink-800"}`
              }
            >
              {label}
            </NavLink>
          ))}
        </nav>
        <div className="mt-6 space-y-2">
          {user && <div className="truncate px-1 text-xs text-slate-500">{user.email}</div>}
          <button className="btn-ghost w-full" onClick={() => setDark((value) => !value)}>
            {dark ? "Светлая тема" : "Тёмная тема"}
          </button>
          {authMode !== "none" && (
            <button className="btn-ghost w-full" onClick={logout}>
              Выйти
            </button>
          )}
        </div>
      </aside>
      <main className="p-4 md:p-6 lg:p-8">{children}</main>
    </div>
  );
}
