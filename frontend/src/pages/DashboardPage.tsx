import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api, scoreLabel, statusClass } from "../api";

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

  const cards = [
    ["Хосты", data.host_count],
    ["Проанализировано", data.analyzed_host_count],
    ["Средний Score", scoreLabel(data.average_compliance)],
    ["Critical Missing", data.critical_missing_total],
    ["High Missing", data.high_missing_total],
    ["Unknown Event ID", data.unknown_total],
    ["С ухудшением", data.hosts_with_regression],
  ];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold">Dashboard</h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">Обзор полноты сбора Windows Event Logs по хостам.</p>
      </div>
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {cards.map(([label, value]) => (
          <div key={String(label)} className="panel p-4">
            <div className="text-xs uppercase tracking-wide text-slate-500">{label}</div>
            <div className="mt-2 text-2xl font-semibold">{value}</div>
          </div>
        ))}
      </div>
      <div className="panel p-4">
        <h2 className="mb-3 font-medium">Compliance по хостам</h2>
        <div className="h-64">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={chart}>
              <XAxis dataKey="name" hide />
              <YAxis domain={[0, 100]} />
              <Tooltip />
              <Bar dataKey="score" fill="#1f6feb" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>
      <div className="panel overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-paper-200 p-4 dark:border-ink-700">
          <h2 className="font-medium">Хосты</h2>
          <input className="input max-w-xs" placeholder="Поиск…" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <div className="overflow-x-auto">
          <table className="min-w-full text-sm">
            <thead className="bg-paper-100/80 text-left dark:bg-ink-800">
              <tr>
                <th className="px-4 py-3">Hostname</th>
                <th className="px-4 py-3">Profile</th>
                <th className="px-4 py-3">Последняя проверка</th>
                <th className="px-4 py-3">Score</th>
                <th className="px-4 py-3">Critical</th>
                <th className="px-4 py-3">High</th>
                <th className="px-4 py-3">Δ</th>
                <th className="px-4 py-3">Статус</th>
              </tr>
            </thead>
            <tbody>
              {hosts.map((host: any) => (
                <tr key={host.id} className="border-t border-paper-200 dark:border-ink-700">
                  <td className="px-4 py-3">
                    <Link className="text-accent hover:underline" to={`/hosts/${host.id}`}>
                      {host.hostname}
                    </Link>
                  </td>
                  <td className="px-4 py-3">{host.profiles.map((p: any) => p.name).join(", ") || "—"}</td>
                  <td className="px-4 py-3">{host.last_analyzed_at ? new Date(host.last_analyzed_at).toLocaleString() : "—"}</td>
                  <td className="px-4 py-3 font-mono">{scoreLabel(host.last_score)}</td>
                  <td className="px-4 py-3 text-red-700">{host.last_critical_missing}</td>
                  <td className="px-4 py-3 text-orange-700">{host.last_high_missing}</td>
                  <td className="px-4 py-3">{host.score_delta ?? "—"}</td>
                  <td className="px-4 py-3">
                    <span className={`badge ${statusClass[host.compliance_status] || ""}`}>{host.compliance_status}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      <div className="panel p-4">
        <h2 className="mb-3 font-medium">Последние загрузки</h2>
        <ul className="space-y-2 text-sm">
          {data.recent_uploads.map((run: any) => (
            <li key={run.id} className="flex flex-wrap items-center justify-between gap-2">
              <Link to={`/analyses/${run.id}`} className="text-accent hover:underline">
                {run.hostname} · v{run.version_number}
              </Link>
              <span className="font-mono">{scoreLabel(run.compliance_score)}</span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
