import { FormEvent, useEffect, useMemo, useState } from "react";
import { api } from "../../api";
import { useAuth } from "../../auth";

type OrgOption = {
  id: string;
  name: string;
  slug: string;
  description?: string;
  is_active: boolean;
};

type UserOrg = {
  id: string;
  name: string;
  slug: string;
  role: string;
  is_active?: boolean;
};

type DirectoryUser = {
  id: string;
  email: string;
  full_name: string;
  is_active: boolean;
  is_superadmin?: boolean;
  organizations: UserOrg[];
};

type MembershipDraft = Record<string, { checked: boolean; role: string }>;

function draftFromUser(user: DirectoryUser | null, orgs: OrgOption[]): MembershipDraft {
  const current = new Map((user?.organizations || []).map((item) => [item.id, item.role]));
  const draft: MembershipDraft = {};
  for (const org of orgs) {
    draft[org.id] = {
      checked: current.has(org.id),
      role: current.get(org.id) || "analyst",
    };
  }
  return draft;
}

function OrgCheckpoints({
  orgs,
  draft,
  disabled,
  onChange,
}: {
  orgs: OrgOption[];
  draft: MembershipDraft;
  disabled?: boolean;
  onChange: (next: MembershipDraft) => void;
}) {
  if (!orgs.length) {
    return <div className="text-sm text-ink-600 dark:text-paper-300">Нет организаций, которыми вы можете управлять.</div>;
  }
  return (
    <div className="space-y-2 rounded-md border border-paper-200 p-3 dark:border-ink-700">
      <div className="text-xs uppercase tracking-wide text-ink-600 dark:text-paper-300">Доступ к организациям</div>
      {orgs.map((org) => {
        const row = draft[org.id] || { checked: false, role: "analyst" };
        return (
          <div
            key={org.id}
            className={`flex flex-wrap items-center gap-3 rounded-md px-2 py-2 ${
              row.checked ? "bg-accent-soft/50 dark:bg-ink-800" : "hover:bg-paper-100/80 dark:hover:bg-ink-900"
            }`}
          >
            <label className="flex min-w-[14rem] flex-1 cursor-pointer items-center gap-2 text-sm">
              <input
                type="checkbox"
                disabled={disabled}
                checked={row.checked}
                onChange={(e) =>
                  onChange({
                    ...draft,
                    [org.id]: { ...row, checked: e.target.checked },
                  })
                }
              />
              <span>
                <span className="font-medium">{org.name}</span>
                <span className="ml-2 font-mono text-xs text-ink-600 dark:text-paper-300">{org.slug}</span>
              </span>
            </label>
            <select
              className="input max-w-[9rem] py-1"
              disabled={disabled || !row.checked}
              value={row.role}
              onChange={(e) =>
                onChange({
                  ...draft,
                  [org.id]: { ...row, role: e.target.value },
                })
              }
            >
              <option value="analyst">analyst</option>
              <option value="admin">admin</option>
              <option value="owner">owner</option>
            </select>
          </div>
        );
      })}
    </div>
  );
}

export default function UsersPage() {
  const { can, orgId, refreshMe } = useAuth();
  const [orgs, setOrgs] = useState<OrgOption[]>([]);
  const [users, setUsers] = useState<DirectoryUser[]>([]);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [query, setQuery] = useState("");
  const [editingId, setEditingId] = useState<string | null>(null);
  const [draft, setDraft] = useState<MembershipDraft>({});
  const [editActive, setEditActive] = useState(true);
  const [editPassword, setEditPassword] = useState("");

  const [newEmail, setNewEmail] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newName, setNewName] = useState("");
  const [createDraft, setCreateDraft] = useState<MembershipDraft>({});

  const canWrite = can("org.members.write");

  const load = async () => {
    const data = await api<{ organizations: OrgOption[]; users: DirectoryUser[] }>("/admin/users");
    setOrgs(data.organizations || []);
    setUsers(data.users || []);
    setCreateDraft((prev) => {
      const next = draftFromUser(null, data.organizations || []);
      // Keep previous checks when reloading if same org set.
      for (const org of data.organizations || []) {
        if (prev[org.id]) next[org.id] = prev[org.id];
      }
      // Default: current org checked for new users.
      if (orgId && next[orgId] && !Object.values(prev).some((item) => item.checked)) {
        next[orgId] = { checked: true, role: "analyst" };
      }
      return next;
    });
  };

  useEffect(() => {
    load().catch((err) => setError(err.message));
  }, [orgId]);

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return users;
    return users.filter((user) => {
      const orgsText = user.organizations.map((item) => `${item.name} ${item.slug}`).join(" ");
      return `${user.email} ${user.full_name} ${orgsText}`.toLowerCase().includes(needle);
    });
  }, [users, query]);

  function startEdit(user: DirectoryUser) {
    setEditingId(user.id);
    setDraft(draftFromUser(user, orgs));
    setEditActive(user.is_active);
    setEditPassword("");
    setMessage("");
    setError("");
  }

  async function saveMemberships(userId: string) {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const memberships = Object.entries(draft)
        .filter(([, value]) => value.checked)
        .map(([organization_id, value]) => ({ organization_id, role: value.role }));
      await api(`/users/${userId}/memberships`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          memberships,
          is_active: editActive,
          password: editPassword || null,
        }),
      });
      setMessage("Доступ к организациям сохранён");
      setEditingId(null);
      await refreshMe();
      await load();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function createUser(e: FormEvent) {
    e.preventDefault();
    const memberships = Object.entries(createDraft)
      .filter(([, value]) => value.checked)
      .map(([organization_id, value]) => ({ organization_id, role: value.role }));
    if (!memberships.length) {
      setError("Отметьте хотя бы одну организацию");
      return;
    }
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await api("/admin/users", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: newEmail,
          password: newPassword,
          full_name: newName,
          memberships,
        }),
      });
      setMessage("Пользователь создан");
      setNewEmail("");
      setNewPassword("");
      setNewName("");
      setCreateDraft(draftFromUser(null, orgs));
      if (orgId) {
        setCreateDraft((prev) => ({ ...prev, [orgId]: { checked: true, role: "analyst" } }));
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
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="page-title">Пользователи</h1>
          <p className="page-subtitle">Отметьте организации чекбоксами — пользователь увидит их в переключателе tenant.</p>
        </div>
        <input className="input max-w-xs" placeholder="Поиск email / org…" value={query} onChange={(e) => setQuery(e.target.value)} />
      </div>

      {error && <div className="text-sm text-red-600">{error}</div>}
      {message && <div className="text-sm text-emerald-700 dark:text-emerald-400">{message}</div>}

      <div className="space-y-3">
        {filtered.map((user) => {
          const open = editingId === user.id;
          return (
            <div key={user.id} className="panel p-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="font-medium">
                    {user.email}
                    {user.is_superadmin && <span className="ml-2 badge bg-amber-100 text-amber-900">superadmin</span>}
                    {!user.is_active && <span className="ml-2 badge bg-slate-100 text-slate-600">выкл.</span>}
                  </div>
                  <div className="text-sm text-ink-600 dark:text-paper-300">{user.full_name || "—"}</div>
                  <div className="mt-2 flex flex-wrap gap-2">
                    {user.organizations.length ? (
                      user.organizations.map((org) => (
                        <span key={org.id} className="badge bg-paper-100 text-ink-800 dark:bg-ink-800 dark:text-paper-100">
                          {org.name}
                          <span className="ml-1 font-mono text-[10px] opacity-70">{org.role}</span>
                        </span>
                      ))
                    ) : (
                      <span className="text-xs text-ink-600">Нет организаций</span>
                    )}
                  </div>
                </div>
                {canWrite && (
                  <button type="button" className="btn-ghost" onClick={() => (open ? setEditingId(null) : startEdit(user))}>
                    {open ? "Свернуть" : "Организации…"}
                  </button>
                )}
              </div>

              {open && canWrite && (
                <div className="mt-4 space-y-3 border-t border-paper-200 pt-4 dark:border-ink-700">
                  <OrgCheckpoints orgs={orgs} draft={draft} disabled={busy} onChange={setDraft} />
                  <div className="flex flex-wrap items-end gap-3">
                    <label className="flex items-center gap-2 text-sm">
                      <input type="checkbox" checked={editActive} onChange={(e) => setEditActive(e.target.checked)} />
                      Пользователь активен
                    </label>
                    <label className="block text-sm">
                      Новый пароль
                      <input
                        className="input mt-1 max-w-xs"
                        type="password"
                        autoComplete="new-password"
                        value={editPassword}
                        onChange={(e) => setEditPassword(e.target.value)}
                        placeholder="не менять"
                      />
                    </label>
                    <button type="button" className="btn-primary" disabled={busy} onClick={() => saveMemberships(user.id)}>
                      Сохранить доступы
                    </button>
                  </div>
                </div>
              )}
            </div>
          );
        })}
        {!filtered.length && <div className="panel p-4 text-sm text-ink-600">Пользователи не найдены</div>}
      </div>

      {canWrite && (
        <form className="panel space-y-4 p-4" onSubmit={createUser}>
          <h2 className="text-lg font-medium">Новый пользователь</h2>
          <div className="grid gap-3 sm:grid-cols-3">
            <label className="block text-sm">
              Email
              <input className="input mt-1" type="text" required value={newEmail} onChange={(e) => setNewEmail(e.target.value)} autoComplete="off" />
            </label>
            <label className="block text-sm">
              Имя
              <input className="input mt-1" value={newName} onChange={(e) => setNewName(e.target.value)} />
            </label>
            <label className="block text-sm">
              Пароль
              <input
                className="input mt-1"
                type="password"
                required
                minLength={8}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                autoComplete="new-password"
              />
            </label>
          </div>
          <OrgCheckpoints orgs={orgs} draft={createDraft} disabled={busy} onChange={setCreateDraft} />
          <button className="btn-primary" disabled={busy} type="submit">
            Создать пользователя
          </button>
        </form>
      )}
    </div>
  );
}
