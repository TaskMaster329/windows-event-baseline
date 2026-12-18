import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api, scoreLabel, statusClass } from "../api";
import OacButton from "../components/OacButton";

export default function DashboardPage() {
  const [data, setData] = useState<any>(null);
  const [error, setError] = useState("");
  const [q, setQ] = useState("");

  useEffect(() => {
    api("/dashboard")
      .then(setData)
      .catch((err) => setError(err.message));
  }, []);

  const hosts = useMemo(() => {
    const items = data?.hosts || [];
    if (!q.trim()) return items;
    const needle = q.toLowerCase();
    return items.filter(
      (host: any) =>
        host.hostname.toLowerCase().includes(needle) ||
        host.profiles.some((p: any) => p.name.toLowerCase().includes(needle) || p.code.toLowerCase().includes(needle))
    );
  }, [data, q]);

  const criticalHosts = useMemo(
    () => (data?.hosts || []).filter((h: any) => (h.last_critical_missing ?? 0) > 0).slice(0, 8),
    [data]
  );

  const chart = useMemo(
    () =>
      (data?.hosts || [])
        .filter((host: any) => host.last_score != null)
        .slice(0, 12)
        .map((host: any) => ({ name: host.hostname, score: host.last_score, critical: host.last_critical_missing })),
    [data]
  );

  if (error) return <div className="text-red-600">{error}</div>;
  if (!data) return <div>Загрузка…</div>;

  const cards: { label: string; value: string | number; to: string }[] = [
    { label: "Хосты", value: data.host_count, to: "/hosts" },
    { label: "Проанализировано", value: data.analyzed_host_count, to: "/history" },
    { label: "Средний Score", value: scoreLabel(data.average_compliance), to: "/matrix" },
    { label: "Critical Missing", value: data.critical_missing_total, to: "/hosts" },
    { label: "High Missing", value: data.high_missing_total, to: "/hosts" },
    { label: "Неизвестные события", value: data.unknown_total, to: "/events" },
    { label: "С ухудшением", value: data.hosts_with_regression, to: "/history" },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="page-title">Dashboard</h1>
          <p className="page-subtitle">Обзор хостов. Пункты ОАЦ те же, привязка событий Linux будет задана отдельно.</p>
        </div>
        <OacButton className="btn-primary" />
      </div>
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {cards.map((card) => (
          <Link key={card.label} to={card.to} className="stat-card">
            <div className="stat-card-label">{card.label}</div>
            <div className={`stat-card-value ${card.label === "Critical Missing" ? "text-red-600 dark:text-red-300" : ""}`}>
              {card.value}
            </div>
          </Link>
        ))}
      </div>

      {!!criticalHosts.length && (
        <div className="panel border-red-200/80 p-5 dark:border-red-900">
          <h2 className="mb-3 text-sm font-semibold tracking-tight text-red-800 dark:text-red-200">
            Хосты с Critical Missing
          </h2>
          <ul className="space-y-2 text-sm">
            {criticalHosts.map((host: any) => (
              <li key={host.id} className="flex flex-wrap items-center justify-between gap-2">
                <Link className="font-medium text-accent hover:underline" to={`/hosts/${host.id}`}>
                  {host.hostname}
                </Link>
                <span className="text-red-700">critical: {host.last_critical_missing}</span>
                <span className="font-mono">{scoreLabel(host.last_score)}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="panel p-5">
        <h2 className="mb-3 text-sm font-semibold tracking-tight">Compliance по хостам</h2>
        <div className="h-64">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={chart}>
              <XAxis dataKey="name" hide />
              <YAxis domain={[0, 100]} />
              <Tooltip />
              <Bar dataKey="score" fill="var(--accent)" radius={[6, 6, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="panel overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-paper-200/80 p-4 dark:border-ink-700">
          <h2 className="text-sm font-semibold tracking-tight">Хосты</h2>
          <input className="input max-w-xs" placeholder="Поиск…" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>Hostname</th>
                <th>Profile</th>
                <th>Последняя проверка</th>
                <th>Score</th>
                <th>Critical</th>
                <th>High</th>
                <th>Δ</th>
                <th>Статус</th>
              </tr>
            </thead>
            <tbody>
              {hosts.map((host: any) => (
                <tr key={host.id}>
                  <td>
                    <Link className="text-accent hover:underline" to={`/hosts/${host.id}`}>
                      {host.hostname}
                    </Link>
                  </td>
                  <td>{host.profiles.map((p: any) => p.name).join(", ") || "—"}</td>
                  <td>{host.last_analyzed_at ? new Date(host.last_analyzed_at).toLocaleString() : "—"}</td>
                  <td className="font-mono">{scoreLabel(host.last_score)}</td>
                  <td className="text-red-700">{host.last_critical_missing}</td>
                  <td className="text-orange-700">{host.last_high_missing}</td>
                  <td>{host.score_delta ?? "—"}</td>
                  <td>
                    <span className={`badge ${statusClass[host.compliance_status] || ""}`}>{host.compliance_status}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel p-5">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-sm font-semibold tracking-tight">Последние загрузки</h2>
          <Link className="text-sm text-accent hover:underline" to="/history">
            Вся история
          </Link>
        </div>
        <ul className="space-y-2 text-sm">
          {(data.recent_uploads || []).map((run: any) => (
            <li key={run.id} className="flex flex-wrap items-center justify-between gap-2">
              <Link to={`/analyses/${run.id}`} className="text-accent hover:underline">
                {run.hostname} · v{run.version_number}
              </Link>
              <span className="text-ink-600 dark:text-paper-300">{new Date(run.analyzed_at || run.created_at).toLocaleString()}</span>
              <span className="font-mono">{scoreLabel(run.compliance_score)}</span>
            </li>
          ))}
          {!data.recent_uploads?.length && <li className="text-ink-600">Нет загрузок</li>}
        </ul>
      </div>
    </div>
  );
}