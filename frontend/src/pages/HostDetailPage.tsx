import { FormEvent, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, scoreLabel, severityClass, statusClass } from "../api";


export default function HostDetailPage() {
  const { id } = useParams();
  const [host, setHost] = useState<any>(null);
  const [profiles, setProfiles] = useState<any[]>([]);
  const [selected, setSelected] = useState<string[]>([]);
  const [osVersion, setOsVersion] = useState("");
  const [description, setDescription] = useState("");
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  const load = () =>
    api(`/hosts/${id}`)
      .then((data) => {
        setHost(data);
        setSelected(data.profiles.map((p: any) => p.code));
        setOsVersion(data.os_version || "");
        setDescription(data.description || "");
      })
      .catch((err) => setError(err.message));

  useEffect(() => {
    load();
    api("/baselines").then(setProfiles).catch(() => undefined);
  }, [id]);

  async function save(e: FormEvent) {
    e.preventDefault();
    setMessage("");
    setError("");
    try {
      await api(`/hosts/${id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ os_version: osVersion, description, profile_codes: selected }),
      });
      setMessage("Сохранено. Новый анализ будет использовать обновлённые профили.");
      load();
    } catch (err: any) {
      setError(err.message);
    }
  }

  if (!host && !error) return <div>Загрузка…</div>;
  if (!host) return <div className="text-red-600">{error}</div>;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">{host.hostname}</h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Score {scoreLabel(host.last_score)} · Critical {host.last_critical_missing} · High {host.last_high_missing}
          </p>
        </div>
        <Link className="btn-primary" to={`/upload?host=${host.id}`}>
          Загрузить CSV к этому хосту
        </Link>
      </div>
      <form className="panel grid gap-3 p-4 md:grid-cols-2" onSubmit={save}>
        <label className="text-sm">
          OS Version
          <input className="input mt-1" value={osVersion} onChange={(e) => setOsVersion(e.target.value)} />
        </label>
        <label className="text-sm md:col-span-2">
          Описание
          <textarea className="input mt-1" rows={2} value={description} onChange={(e) => setDescription(e.target.value)} />
        </label>
        <div className="md:col-span-2">
          <div className="mb-2 text-sm">Baseline-профили</div>
          <div className="flex flex-wrap gap-2">
            {profiles.map((profile) => {
              const active = selected.includes(profile.code);
              return (
                <button
                  type="button"
                  key={profile.id}
                  className={`badge ${active ? "bg-accent text-white" : "bg-paper-100 dark:bg-ink-800"}`}
                  onClick={() =>
                    setSelected((prev) => (active ? prev.filter((code) => code !== profile.code) : [...prev, profile.code]))
                  }
                >
                  {profile.name}
                </button>
              );
            })}
          </div>
        </div>
        <div className="md:col-span-2">
          <button className="btn-primary" type="submit">
            Сохранить профиль хоста
          </button>
          {message && <span className="ml-3 text-sm text-emerald-700">{message}</span>}
          {error && <span className="ml-3 text-sm text-red-600">{error}</span>}
        </div>
      </form>
      <div className="panel p-4">
        <h2 className="mb-3 font-medium">Текущие проблемы</h2>
        <div className="space-y-2">
          {(host.current_issues || []).map((item: any, index: number) => (
            <div key={`${item.event_id}-${index}`} className="flex flex-wrap gap-2 text-sm">
              <span className="font-mono">{item.event_id}</span>
              <span>{item.name}</span>
              <span className={`badge ${severityClass[item.severity] || ""}`}>{item.severity}</span>
            </div>
          ))}
          {!host.current_issues?.length && <div className="text-sm text-slate-500">Нет обязательных Missing в последней версии.</div>}
        </div>
      </div>
      <div className="panel overflow-x-auto">
        <h2 className="border-b border-paper-200 p-4 font-medium dark:border-ink-700">История загрузок</h2>
        <table className="min-w-full text-sm">
          <thead className="bg-paper-100/80 text-left dark:bg-ink-800">
            <tr>
              <th className="px-4 py-3">Версия</th>
              <th className="px-4 py-3">Дата</th>
              <th className="px-4 py-3">Score</th>
              <th className="px-4 py-3">Critical</th>
              <th className="px-4 py-3">Δ</th>
              <th className="px-4 py-3">Статус</th>
            </tr>
          </thead>
          <tbody>
            {(host.runs || []).map((run: any) => (
              <tr key={run.id} className="border-t border-paper-200 dark:border-ink-700">
                <td className="px-4 py-3">
                  <Link className="text-accent hover:underline" to={`/analyses/${run.id}`}>
                    v{run.version_number}
                  </Link>
                </td>
                <td className="px-4 py-3">{new Date(run.analyzed_at).toLocaleString()}</td>
                <td className="px-4 py-3 font-mono">{scoreLabel(run.compliance_score)}</td>
                <td className="px-4 py-3">{run.critical_missing}</td>
                <td className="px-4 py-3">{run.score_delta ?? "—"}</td>
                <td className="px-4 py-3">
                  <span className={`badge ${statusClass[run.compliance_status] || ""}`}>{run.compliance_status}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
