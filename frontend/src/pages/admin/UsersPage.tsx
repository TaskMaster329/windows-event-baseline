import { FormEvent, useEffect, useState } from "react";
import { api } from "../../api";
import { useAuth } from "../../auth";

type Member = {
  user_id: string;
  email: string;
  full_name?: string;
  role: string;
  is_active: boolean;
  is_superadmin?: boolean;
};

export default function UsersPage() {
  const { orgId, can } = useAuth();
  const [orgName, setOrgName] = useState("");
  const [members, setMembers] = useState<Member[]>([]);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [editRole, setEditRole] = useState("analyst");
  const [editActive, setEditActive] = useState(true);
  const [editPassword, setEditPassword] = useState("");
  const [memberEmail, setMemberEmail] = useState("");
  const [memberPassword, setMemberPassword] = useState("");
  const [memberRole, setMemberRole] = useState("analyst");

  const canWrite = can("org.members.write");

  const load = async () => {
    const settings = await api("/settings");
    const oid = settings.organization?.id;
    setOrgName(settings.organization?.name || "");
    if (!oid) {
      setMembers([]);
      return;
    }
    setMembers(await api(`/orgs/${oid}/members`));
  };

  useEffect(() => {
    load().catch((err) => setError(err.message));
  }, [orgId]);

  async function addMember(e: FormEvent) {
    e.preventDefault();
    const settings = await api("/settings");
    const oid = settings.organization?.id;
    if (!oid) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await api(`/orgs/${oid}/members`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: memberEmail,
          role: memberRole,
          password: memberPassword || null,
        }),
      });
      setMessage("Участник добавлен");
      setMemberEmail("");
      setMemberPassword("");
      await load();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  function startEdit(m: Member) {
    setEditing(m.user_id);
    setEditRole(m.role);
    setEditActive(m.is_active);
    setEditPassword("");
  }

  async function saveEdit(userId: string) {
    const settings = await api("/settings");
    const oid = settings.organization?.id;
    if (!oid) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await api(`/orgs/${oid}/members/${userId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          role: editRole,
          is_active: editActive,
          password: editPassword || null,
        }),
      });
      setMessage("Сохранено");
      setEditing(null);
      await load();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function removeMember(userId: string, email: string) {
    if (!confirm(`Удалить участника ${email} из организации?`)) return;
    const settings = await api("/settings");
    const oid = settings.organization?.id;
    if (!oid) return;
    setBusy(true);
    setError("");
    try {
      await api(`/orgs/${oid}/members/${userId}`, { method: "DELETE" });
      setMessage("Участник удалён");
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
        <h1 className="page-title">Пользователи</h1>
        <p className="page-subtitle">
          Участники организации {orgName || "—"}. Доступ ограничен RBAC в рамках tenant.
        </p>
      </div>

      {error && <div className="text-sm text-red-600">{error}</div>}
      {message && <div className="text-sm text-emerald-700 dark:text-emerald-400">{message}</div>}

      <div className="panel overflow-x-auto">
        <table className="data-table">
          <thead>
            <tr>
              <th>Email</th>
              <th>Имя</th>
              <th>Роль</th>
              <th>Активен</th>
              {canWrite && <th className="text-right">Действия</th>}
            </tr>
          </thead>
          <tbody>
            {members.map((m) => (
              <tr key={m.user_id}>
                <td>
                  {m.email}
                  {m.is_superadmin && <span className="ml-1 badge bg-amber-100 text-amber-900">superadmin</span>}
                </td>
                <td>{m.full_name || "—"}</td>
                <td>
                  {editing === m.user_id ? (
                    <select className="input py-1" value={editRole} onChange={(e) => setEditRole(e.target.value)}>
                      <option value="analyst">analyst</option>
                      <option value="admin">admin</option>
                      <option value="owner">owner</option>
                    </select>
                  ) : (
                    m.role
                  )}
                </td>
                <td>
                  {editing === m.user_id ? (
                    <label className="flex items-center gap-2 text-sm">
                      <input type="checkbox" checked={editActive} onChange={(e) => setEditActive(e.target.checked)} />
                      активен
                    </label>
                  ) : m.is_active ? (
                    "да"
                  ) : (
                    "нет"
                  )}
                </td>
                {canWrite && (
                  <td className="text-right">
                    {editing === m.user_id ? (
                      <div className="flex flex-wrap justify-end gap-2">
                        <input
                          className="input max-w-[10rem] py-1"
                          type="password"
                          placeholder="Новый пароль"
                          value={editPassword}
                          onChange={(e) => setEditPassword(e.target.value)}
                          autoComplete="new-password"
                        />
                        <button type="button" className="btn-primary py-1" disabled={busy} onClick={() => saveEdit(m.user_id)}>
                          Сохранить
                        </button>
                        <button type="button" className="btn-ghost py-1" onClick={() => setEditing(null)}>
                          Отмена
                        </button>
                      </div>
                    ) : (
                      <div className="flex justify-end gap-2">
                        <button type="button" className="btn-ghost py-1" onClick={() => startEdit(m)}>
                          Изменить
                        </button>
                        <button type="button" className="btn-danger py-1" disabled={busy} onClick={() => removeMember(m.user_id, m.email)}>
                          Удалить
                        </button>
                      </div>
                    )}
                  </td>
                )}
              </tr>
            ))}
            {!members.length && (
              <tr>
                <td colSpan={canWrite ? 5 : 4} className="text-center text-ink-600 dark:text-paper-300">
                  Нет участников
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {canWrite && (
        <form className="panel grid gap-3 p-4 sm:grid-cols-2" onSubmit={addMember}>
          <h2 className="page-title text-lg sm:col-span-2">Добавить участника</h2>
          <label className="block text-sm">
            Email
            <input className="input mt-1" type="email" required value={memberEmail} onChange={(e) => setMemberEmail(e.target.value)} />
          </label>
          <label className="block text-sm">
            Пароль (для нового пользователя)
            <input
              className="input mt-1"
              type="password"
              autoComplete="new-password"
              value={memberPassword}
              onChange={(e) => setMemberPassword(e.target.value)}
            />
          </label>
          <label className="block text-sm">
            Роль
            <select className="input mt-1" value={memberRole} onChange={(e) => setMemberRole(e.target.value)}>
              <option value="analyst">analyst</option>
              <option value="admin">admin</option>
              <option value="owner">owner</option>
            </select>
          </label>
          <div className="flex items-end">
            <button className="btn-primary" disabled={busy} type="submit">
              Добавить
            </button>
          </div>
        </form>
      )}
    </div>
  );
}