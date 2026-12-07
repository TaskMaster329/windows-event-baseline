import { FormEvent, useEffect, useState } from "react";
import { api, severityClass } from "../api";
import OacButton from "../components/OacButton";

export default function EventsPage() {
  const [data, setData] = useState<any>({ items: [], notice: "" });
  const [selected, setSelected] = useState<any>(null);
  const [q, setQ] = useState("");
  const [form, setForm] = useState({ event_id: "", channel: "", provider: "", name: "", category: "", default_severity: "medium", source: "manual" });
  const [error, setError] = useState("");

  const load = () =>
    api(`/events${q ? `?q=${encodeURIComponent(q)}` : ""}`)
      .then(setData)
      .catch((err) => setError(err.message));

  useEffect(() => {
    load();
  }, [q]);

  async function openEvent(id: string) {
    setSelected(await api(`/events/${id}`));
  }

  async function create(e: FormEvent) {
    e.preventDefault();
    try {
      await api("/events", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...form, event_id: Number(form.event_id) }),
      });
      setForm({ event_id: "", channel: "", provider: "", name: "", category: "", default_severity: "medium", source: "manual" });
      load();
    } catch (err: any) {
      setError(err.message);
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Каталог событий</h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">{data.notice}</p>
        </div>
        <OacButton />
      </div>
      {error && <div className="text-red-600">{error}</div>}
      <input className="input max-w-md" placeholder="Поиск Event ID / name / category / MITRE" value={q} onChange={(e) => setQ(e.target.value)} />
      <form className="panel grid gap-2 p-4 md:grid-cols-4" onSubmit={create}>
        <input className="input" placeholder="Event ID" value={form.event_id} onChange={(e) => setForm({ ...form, event_id: e.target.value })} required />
        <input className="input" placeholder="Channel" value={form.channel} onChange={(e) => setForm({ ...form, channel: e.target.value })} />
        <input className="input" placeholder="Provider" value={form.provider} onChange={(e) => setForm({ ...form, provider: e.target.value })} />
        <input className="input" placeholder="Name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required />
        <input className="input" placeholder="Category" value={form.category} onChange={(e) => setForm({ ...form, category: e.target.value })} />
        <select className="input" value={form.default_severity} onChange={(e) => setForm({ ...form, default_severity: e.target.value })}>
          {["critical", "high", "medium", "low"].map((item) => (
            <option key={item}>{item}</option>
          ))}
        </select>
        <button className="btn-primary md:col-span-2" type="submit">
          Добавить в каталог
        </button>
      </form>
      <div className="grid gap-4 xl:grid-cols-[1.4fr_1fr]">
        <div className="panel overflow-x-auto">
          <table className="min-w-full text-sm">
            <thead className="bg-paper-100/80 text-left dark:bg-ink-800">
              <tr>
                <th className="px-3 py-2">Event ID</th>
                <th className="px-3 py-2">Name</th>
                <th className="px-3 py-2">Channel</th>
                <th className="px-3 py-2">Category</th>
                <th className="px-3 py-2">Severity</th>
                <th className="px-3 py-2">MITRE</th>
                <th className="px-3 py-2">Profiles</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((item: any) => (
                <tr
                  key={item.id}
                  className="cursor-pointer border-t border-paper-200 hover:bg-paper-100/60 dark:border-ink-700 dark:hover:bg-ink-800"
                  onClick={() => openEvent(item.id)}
                >
                  <td className="px-3 py-2 font-mono">{item.event_id}</td>
                  <td className="px-3 py-2">{item.name}</td>
                  <td className="px-3 py-2">{item.channel}</td>
                  <td className="px-3 py-2">{item.category}</td>
                  <td className="px-3 py-2">
                    <span className={`badge ${severityClass[item.default_severity] || ""}`}>{item.default_severity}</span>
                  </td>
                  <td className="px-3 py-2">{item.mitre_technique_id || "—"}</td>
                  <td className="px-3 py-2">{(item.baseline_profiles || []).join(", ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="panel p-4">
          <h2 className="mb-3 font-medium">Карточка события</h2>
          {!selected && <div className="text-sm text-slate-500">Выберите событие в таблице.</div>}
          {selected && (
            <div className="space-y-2 text-sm">
              <div className="text-lg font-semibold">
                {selected.event_id} · {selected.name}
              </div>
              <div>Channel: {selected.channel || "—"}</div>
              <div>Provider: {selected.provider || "—"}</div>
              <div>Category: {selected.category}</div>
              <div>Source: {selected.source}</div>
              <div>Confidence: {selected.source_confidence}</div>
              <p>{selected.description}</p>
              {selected.doc_url && (
                <a className="text-accent hover:underline" href={selected.doc_url} target="_blank" rel="noreferrer">
                  Документация Microsoft
                </a>
              )}
              {selected.mitre && (
                <div className="rounded-md bg-paper-100 p-3 dark:bg-ink-800">
                  <div className="font-medium">
                    {selected.mitre.technique_id} · {selected.mitre.name}
                  </div>
                  <div className="text-xs text-slate-500">{selected.mitre.tactic}</div>
                  <p className="mt-2">{selected.mitre.detection_notes}</p>
                  <a className="text-accent hover:underline" href={selected.mitre.url} target="_blank" rel="noreferrer">
                    attack.mitre.org
                  </a>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
