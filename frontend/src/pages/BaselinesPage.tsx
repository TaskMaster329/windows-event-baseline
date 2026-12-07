import { FormEvent, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import OacButton from "../components/OacButton";

export default function BaselinesPage() {
  const [items, setItems] = useState<any[]>([]);
  const [code, setCode] = useState("");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [error, setError] = useState("");

  const load = () => api("/baselines").then(setItems).catch((err) => setError(err.message));
  useEffect(() => {
    load();
  }, []);

  async function create(e: FormEvent) {
    e.preventDefault();
    try {
      await api("/baselines", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code, name, description }),
      });
      setCode("");
      setName("");
      setDescription("");
      load();
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function remove(id: string) {
    if (!confirm("Удалить профиль?")) return;
    try {
      await api(`/baselines/${id}`, { method: "DELETE" });
      load();
    } catch (err: any) {
      setError(err.message);
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Baseline Profiles</h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">Изменения версионируются и не переписывают прошлые анализы.</p>
        </div>
        <OacButton />
      </div>
      {error && <div className="text-red-600">{error}</div>}
      <form className="panel grid gap-3 p-4 md:grid-cols-4" onSubmit={create}>
        <input className="input" placeholder="code" value={code} onChange={(e) => setCode(e.target.value)} required />
        <input className="input" placeholder="name" value={name} onChange={(e) => setName(e.target.value)} required />
        <input className="input" placeholder="description" value={description} onChange={(e) => setDescription(e.target.value)} />
        <button className="btn-primary" type="submit">
          Создать профиль
        </button>
      </form>
      <div className="panel overflow-x-auto">
        <table className="min-w-full text-sm">
          <thead className="bg-paper-100/80 text-left dark:bg-ink-800">
            <tr>
              <th className="px-4 py-3">Name</th>
              <th className="px-4 py-3">Code</th>
              <th className="px-4 py-3">Version</th>
              <th className="px-4 py-3">Events</th>
              <th className="px-4 py-3">Hosts</th>
              <th className="px-4 py-3"></th>
            </tr>
          </thead>
          <tbody>
            {items.map((item) => (
              <tr key={item.id} className="border-t border-paper-200 dark:border-ink-700">
                <td className="px-4 py-3">
                  <Link className="text-accent hover:underline" to={`/baselines/${item.id}`}>
                    {item.name}
                  </Link>
                </td>
                <td className="px-4 py-3 font-mono">{item.code}</td>
                <td className="px-4 py-3">v{item.current_version}</td>
                <td className="px-4 py-3">{item.requirement_count}</td>
                <td className="px-4 py-3">{item.host_count}</td>
                <td className="px-4 py-3">
                  {!item.is_builtin && (
                    <button className="btn-ghost" onClick={() => remove(item.id)}>
                      Удалить
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
