import { FormEvent, useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { api, downloadUrl, severityClass } from "../api";

export default function BaselineDetailPage() {
  const { id } = useParams();
  const [profile, setProfile] = useState<any>(null);
  const [eventId, setEventId] = useState("4624");
  const [name, setName] = useState("");
  const [severity, setSeverity] = useState("high");
  const [left, setLeft] = useState(1);
  const [right, setRight] = useState(1);
  const [diff, setDiff] = useState<any>(null);
  const [error, setError] = useState("");

  const load = () =>
    api(`/baselines/${id}`)
      .then((data) => {
        setProfile(data);
        if (data.versions?.length) {
          setRight(data.versions[0].version_number);
          setLeft(data.versions[Math.min(1, data.versions.length - 1)]?.version_number || 1);
        }
      })
      .catch((err) => setError(err.message));

  useEffect(() => {
    load();
  }, [id]);

  async function addRequirement(e: FormEvent) {
    e.preventDefault();
    try {
      await api(`/baselines/${id}/requirements`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          event_id: Number(eventId),
          name: name || `Event ${eventId}`,
          severity,
          mandatory: true,
          applicable: true,
          channel: "Security",
          provider: "Microsoft-Windows-Security-Auditing",
          source: "manual",
        }),
      });
      setName("");
      load();
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function changeSeverity(requirementId: string, next: string) {
    await api(`/requirements/${requirementId}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ severity: next }),
    });
    load();
  }

  async function removeRequirement(requirementId: string) {
    await api(`/requirements/${requirementId}`, { method: "DELETE" });
    load();
  }

  async function compare() {
    setDiff(await api(`/baselines/${id}/versions/diff?left=${left}&right=${right}`));
  }

  if (!profile && !error) return <div>Загрузка…</div>;
  if (!profile) return <div className="text-red-600">{error}</div>;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">{profile.name}</h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            {profile.code} · v{profile.current_version}
          </p>
          <p className="mt-2 max-w-3xl text-sm">{profile.description}</p>
        </div>
        <button className="btn-ghost" onClick={() => downloadUrl(`/baselines/${profile.id}/export`)}>
          Экспорт JSON
        </button>
      </div>
      {error && <div className="text-red-600">{error}</div>}
      <form className="panel grid gap-3 p-4 md:grid-cols-4" onSubmit={addRequirement}>
        <input className="input" value={eventId} onChange={(e) => setEventId(e.target.value)} placeholder="Event ID" />
        <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="Name" />
        <select className="input" value={severity} onChange={(e) => setSeverity(e.target.value)}>
          {["critical", "high", "medium", "low"].map((item) => (
            <option key={item} value={item}>
              {item}
            </option>
          ))}
        </select>
        <button className="btn-primary" type="submit">
          Добавить Event ID
        </button>
      </form>
      <div className="panel overflow-x-auto">
        <table className="min-w-full text-sm">
          <thead className="bg-paper-100/80 text-left dark:bg-ink-800">
            <tr>
              <th className="px-3 py-2">Event ID</th>
              <th className="px-3 py-2">Channel</th>
              <th className="px-3 py-2">Name</th>
              <th className="px-3 py-2">Severity</th>
              <th className="px-3 py-2">Mandatory</th>
              <th className="px-3 py-2">MITRE</th>
              <th className="px-3 py-2"></th>
            </tr>
          </thead>
          <tbody>
            {profile.requirements.map((item: any) => (
              <tr key={item.id} className="border-t border-paper-200 dark:border-ink-700">
                <td className="px-3 py-2 font-mono">{item.event_id}</td>
                <td className="px-3 py-2">{item.channel || "—"}</td>
                <td className="px-3 py-2">{item.name}</td>
                <td className="px-3 py-2">
                  <select
                    className={`badge ${severityClass[item.severity] || ""}`}
                    value={item.severity}
                    onChange={(e) => changeSeverity(item.id, e.target.value)}
                  >
                    {["critical", "high", "medium", "low"].map((value) => (
                      <option key={value} value={value}>
                        {value}
                      </option>
                    ))}
                  </select>
                </td>
                <td className="px-3 py-2">{item.mandatory ? "да" : "нет"}</td>
                <td className="px-3 py-2">{item.mitre_technique_id || "—"}</td>
                <td className="px-3 py-2">
                  <button className="btn-ghost" onClick={() => removeRequirement(item.id)}>
                    Удалить
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="panel p-4">
        <h2 className="mb-3 font-medium">Сравнение версий Baseline</h2>
        <div className="mb-3 flex flex-wrap gap-2">
          <select className="input max-w-[140px]" value={left} onChange={(e) => setLeft(Number(e.target.value))}>
            {profile.versions.map((item: any) => (
              <option key={item.id} value={item.version_number}>
                v{item.version_number}
              </option>
            ))}
          </select>
          <select className="input max-w-[140px]" value={right} onChange={(e) => setRight(Number(e.target.value))}>
            {profile.versions.map((item: any) => (
              <option key={item.id} value={item.version_number}>
                v{item.version_number}
              </option>
            ))}
          </select>
          <button className="btn-ghost" onClick={compare}>
            Сравнить
          </button>
        </div>
        {diff && (
          <pre className="overflow-auto rounded-md bg-paper-100 p-3 text-xs dark:bg-ink-800">{JSON.stringify(diff, null, 2)}</pre>
        )}
      </div>
    </div>
  );
}
