import { FormEvent, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../../api";
import { useAuth } from "../../auth";

type OrgRow = {
  id: string;
  name: string;
  slug: string;
  description?: string;
  is_active: boolean;
  role?: string;
  member_count?: number;
  host_count?: number;
  created_at?: string;
  updated_at?: string;
};

export default function OrganizationsPage() {
  const { can, refreshMe, orgId, setOrgId } = useAuth();
  const [items, setItems] = useState<OrgRow[]>([]);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [editName, setEditName] = useState("");
  const [editSlug, setEditSlug] = useState("");
  const [editDescription, setEditDescription] = useState("");
  const [editActive, setEditActive] = useState(true);
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [description, setDescription] = useState("");

  const canWrite = can("org.write");
  const canCreate = can("org.create");

  const load = async () => {
    const rows = await api<OrgRow[]>("/orgs?include_inactive=true");
    setItems(rows);
  };

  useEffect(() => {
    load().catch((err) => setError(err.message));
  }, [orgId]);

  function startEdit(org: OrgRow) {
    setEditing(org.id);
    setEditName(org.name);
    setEditSlug(org.slug);
    setEditDescription(org.description || "");
    setEditActive(org.is_active);
    setMessage("");
    setError("");
  }

  async function createOrg(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await api("/orgs", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, slug, description }),
      });
      setName("");
      setSlug("");
      setDescription("");
      setMessage("Организация создана");
      await refreshMe();
      await load();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function saveEdit(e: FormEvent) {
    e.preventDefault();
    if (!editing) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await api(`/orgs/${editing}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: editName,
          slug: editSlug,
          description: editDescription,
          is_active: editActive,
        }),
      });
      setEditing(null);
      setMessage("Организация обновлена");
      await refreshMe();
      await load();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function deactivate(org: OrgRow) {
    if (!confirm(`Деактивировать организацию «${org.name}»? Хосты сохранятся, доступ будет ограничен.`)) return;
    setBusy(true);
    setError("");
    try {
      await api(`/orgs/${org.id}/deactivate`, { method: "POST" });
      setMessage("Организация деактивирована");
      await load();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function remove(org: OrgRow) {
    if (!confirm(`Удалить организацию «${org.name}» безвозвратно? Хосты и членства будут удалены.`)) return;
    setBusy(true);
    setError("");
    try {
      await api(`/orgs/${org.id}?force=true`, { method: "DELETE" });
      setMessage("Организация удалена");
      if (orgId === org.id) {
        await refreshMe();
      }
      await load();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="page-title">Организации</h1>
        <p className="page-subtitle">Изоляция данных по тенантам: хосты и анализы только внутри организации.</p>
      </div>

      {message && <div className="text-sm text-emerald-700 dark:text-emerald-400">{message}</div>}
      {error && <div className="text-sm text-red-600">{error}</div>}

      <div className="panel overflow-auto">
        <table className="data-table">
          <thead>
            <tr>
              <th>Название</th>
              <th>Slug</th>
              <th>Участники</th>
              <th>Хосты</th>
              <th>Статус</th>
              <th>Роль</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {items.map((org) => (
              <tr key={org.id} className={org.id === orgId ? "bg-accent-soft/40 dark:bg-ink-800/60" : undefined}>
                <td>
                  <div className="font-medium">{org.name}</div>
                  {org.description ? <div className="text-xs text-ink-600 dark:text-paper-300">{org.description}</div> : null}
                </td>
                <td className="font-mono text-xs">{org.slug}</td>
                <td>{org.member_count ?? "—"}</td>
                <td>{org.host_count ?? "—"}</td>
                <td>
                  <span className={`badge ${org.is_active ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200" : "bg-slate-100 text-slate-600"}`}>
                    {org.is_active ? "активна" : "выкл."}
                  </span>
                </td>
                <td className="font-mono text-xs">{org.role || "—"}</td>
                <td className="space-x-2 whitespace-nowrap text-right">
                  {org.id !== orgId && org.is_active && (
                    <button
                      type="button"
                      className="btn-ghost"
                      onClick={() => {
                        setOrgId(org.id);
                        window.location.reload();
                      }}
                    >
                      Перейти
                    </button>
                  )}
                  {canWrite && (
                    <button type="button" className="btn-ghost" onClick={() => startEdit(org)}>
                      Изменить
                    </button>
                  )}
                  {canWrite && org.is_active && (
                    <button type="button" className="btn-ghost" disabled={busy} onClick={() => deactivate(org)}>
                      Выкл.
                    </button>
                  )}
                  {can("org.write") && org.role === "owner" && (
                    <button type="button" className="btn-ghost text-red-700" disabled={busy} onClick={() => remove(org)}>
                      Удалить
                    </button>
                  )}
                  <Link className="btn-ghost inline-flex" to="/admin/users">
                    Участники
                  </Link>
                </td>
              </tr>
            ))}
            {!items.length && (
              <tr>
                <td colSpan={7} className="text-ink-600">
                  Нет организаций
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {editing && canWrite && (
        <form className="panel grid gap-3 p-4 sm:grid-cols-2" onSubmit={saveEdit}>
          <h2 className="font-medium sm:col-span-2">Редактирование</h2>
          <label className="block text-sm">
            Название
            <input className="input mt-1" required value={editName} onChange={(e) => setEditName(e.target.value)} />
          </label>
          <label className="block text-sm">
            Slug
            <input className="input mt-1" required value={editSlug} onChange={(e) => setEditSlug(e.target.value)} />
          </label>
          <label className="block text-sm sm:col-span-2">
            Описание
            <textarea className="input mt-1" rows={2} value={editDescription} onChange={(e) => setEditDescription(e.target.value)} />
          </label>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={editActive} onChange={(e) => setEditActive(e.target.checked)} />
            Активна
          </label>
          <div className="flex gap-2 sm:col-span-2">
            <button className="btn-primary" disabled={busy} type="submit">
              Сохранить
            </button>
            <button className="btn-ghost" type="button" onClick={() => setEditing(null)}>
              Отмена
            </button>
          </div>
        </form>
      )}

      {canCreate && (
        <form className="panel grid gap-3 p-4 sm:grid-cols-2" onSubmit={createOrg}>
          <h2 className="font-medium sm:col-span-2">Новая организация</h2>
          <label className="block text-sm">
            Название
            <input className="input mt-1" required value={name} onChange={(e) => setName(e.target.value)} />
          </label>
          <label className="block text-sm">
            Slug
            <input className="input mt-1" required value={slug} onChange={(e) => setSlug(e.target.value)} placeholder="acme" />
          </label>
          <label className="block text-sm sm:col-span-2">
            Описание
            <textarea className="input mt-1" rows={2} value={description} onChange={(e) => setDescription(e.target.value)} />
          </label>
          <div>
            <button className="btn-primary" disabled={busy} type="submit">
              Создать
            </button>
          </div>
        </form>
      )}
    </div>
  );
}
