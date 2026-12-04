import { Link, NavLink } from "react-router-dom";
import { ReactNode, useEffect, useState } from "react";

const links = [
  ["/", "Dashboard"],
  ["/hosts", "Хосты"],
  ["/upload", "Загрузка CSV"],
  ["/history", "История анализов"],
  ["/baselines", "Baseline"],
  ["/events", "Каталог событий"],
  ["/reports", "Отчёты"],
  ["/settings", "Настройки"],
];

export default function Layout({ children }: { children: ReactNode }) {
  const [dark, setDark] = useState(() => localStorage.getItem("weba-theme") === "dark");

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    localStorage.setItem("weba-theme", dark ? "dark" : "light");
  }, [dark]);

  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[240px_1fr]">
      <aside className="border-b border-paper-200 bg-[linear-gradient(180deg,#f5f3ef_0%,#e8ece8_100%)] p-4 dark:border-ink-700 dark:bg-[linear-gradient(180deg,#151b23_0%,#0f1419_100%)] lg:border-b-0 lg:border-r">
        <Link to="/" className="mb-6 block">
          <div className="text-xs uppercase tracking-[0.2em] text-slate-500">SOC Tooling</div>
          <div className="text-lg font-semibold leading-tight">WEBA</div>
          <div className="text-sm text-slate-600 dark:text-slate-400">Event Baseline Analyzer</div>
        </Link>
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
        <button className="btn-ghost mt-6 w-full" onClick={() => setDark((value) => !value)}>
          {dark ? "Светлая тема" : "Тёмная тема"}
        </button>
      </aside>
      <main className="p-4 md:p-6 lg:p-8">{children}</main>
    </div>
  );
}
