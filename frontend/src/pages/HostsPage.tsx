import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, scoreLabel, statusClass } from "../api";

export default function HostsPage() {
  const [hosts, setHosts] = useState<any[]>([]);
  const [q, setQ] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    api(`/hosts${q ? `?q=${encodeURIComponent(q)}` : ""}`)
      .then(setHosts)
      .catch((err) => setError(err.message));
  }, [q]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Хосты</h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">Повторная загрузка CSV создаёт новую версию анализа, а не новый хост.</p>
        </div>
        <input className="input max-w-sm" placeholder="Поиск hostname / profile" value={q} onChange={(e) => setQ(e.target.value)} />
      </div>
      {error && <div className="text-red-600">{error}</div>}
      <div className="panel overflow-x-auto">
        <table className="min-w-full text-sm">
          <thead className="bg-paper-100/80 text-left dark:bg-ink-800">
            <tr>
              <th className="px-4 py-3">Hostname</th>
              <th className="px-4 py-3">OS</th>
              <th className="px-4 py-3">Profiles</th>
              <th className="px-4 py-3">Версий</th>
              <th className="px-4 py-3">Score</th>
              <th className="px-4 py-3">Статус</th>
            </tr>
          </thead>
          <tbody>
            {hosts.map((host) => (
              <tr key={host.id} className="border-t border-paper-200 dark:border-ink-700">
                <td className="px-4 py-3">
                  <Link className="text-accent hover:underline" to={`/hosts/${host.id}`}>
                    {host.hostname}
                  </Link>
                </td>
                <td className="px-4 py-3">{host.os_version || "—"}</td>
                <td className="px-4 py-3">{host.profiles.map((p: any) => p.name).join(", ")}</td>
                <td className="px-4 py-3">{host.version_count}</td>
                <td className="px-4 py-3 font-mono">{scoreLabel(host.last_score)}</td>
                <td className="px-4 py-3">
                  <span className={`badge ${statusClass[host.compliance_status] || ""}`}>{host.compliance_status}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
