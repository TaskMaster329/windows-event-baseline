import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api, scoreLabel, statusClass } from "../api";
import { useAuth } from "../auth";
import OacButton from "../components/OacButton";

export default function HostsPage() {
  const { can } = useAuth();
  const navigate = useNavigate();
  const [hosts, setHosts] = useState<any[]>([]);
  const [q, setQ] = useState("");
  const [error, setError] = useState("");
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = () =>
    api(`/hosts${q ? `?q=${encodeURIComponent(q)}` : ""}`)
      .then(setHosts)
      .catch((err) => setError(err.message));

  useEffect(() => {
    load();
  }, [q]);

  async function removeHost(id: string, hostname: string) {
    if (!confirm(`Удалить хост «${hostname}» и все связанные анализы?`)) return;
    setBusyId(id);
    setError("");
    try {
      await api(`/hosts/${id}`, { method: "DELETE" });
      await load();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="page-title">Хосты</h1>
          <p className="page-subtitle">Повторный запрос ClickHouse создаёт новую версию анализа, а не новый хост.</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <OacButton />
          {can("upload.run") && (
            <Link className="btn-primary" to="/clickhouse">
              ClickHouse
            </Link>
          )}
          <input className="input max-w-sm" placeholder="Поиск hostname / profile" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
      </div>
      {error && <div className="text-red-600">{error}</div>}
      <div className="panel overflow-x-auto">
        <table className="data-table">
          <thead>
            <tr>
              <th>Hostname</th>
              <th>OS</th>
              <th>Profiles</th>
              <th>Версий</th>
              <th>Последний анализ</th>
              <th>Score</th>
              <th>Critical</th>
              <th>Статус</th>
              {can("hosts.delete") && <th />}
            </tr>
          </thead>
          <tbody>
            {hosts.map((host) => (
              <tr key={host.id}>
                <td>
                  <Link className="font-medium text-accent hover:underline" to={`/hosts/${host.id}`}>
                    {host.hostname}
                  </Link>
                </td>
                <td>{host.os_version || "—"}</td>
                <td>{host.profiles.map((p: any) => p.name).join(", ")}</td>
                <td>{host.version_count}</td>
                <td className="whitespace-nowrap text-xs">
                  {host.last_analyzed_at ? new Date(host.last_analyzed_at).toLocaleString() : "—"}
                </td>
                <td className="font-mono">{scoreLabel(host.last_score)}</td>
                <td className={host.last_critical_missing ? "text-red-700" : ""}>{host.last_critical_missing ?? "—"}</td>
                <td>
                  <span className={`badge ${statusClass[host.compliance_status] || ""}`}>{host.compliance_status}</span>
                </td>
                {can("hosts.delete") && (
                  <td className="text-right">
                    <button
                      type="button"
                      className="btn-danger py-1 text-xs"
                      disabled={busyId === host.id}
                      onClick={() => removeHost(host.id, host.hostname)}
                    >
                      Удалить
                    </button>
                  </td>
                )}
              </tr>
            ))}
            {!hosts.length && (
              <tr>
                <td colSpan={can("hosts.delete") ? 9 : 8} className="text-center text-ink-600">
                  Хостов нет —{" "}
                  {can("upload.run") && (
                    <button type="button" className="text-accent underline" onClick={() => navigate("/clickhouse")}>
                      загрузите из ClickHouse
                    </button>
                  )}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}