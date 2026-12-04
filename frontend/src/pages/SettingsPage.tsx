import { FormEvent, useEffect, useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";

export default function SettingsPage() {
  const { orgId, refreshMe } = useAuth();
  const [settings, setSettings] = useState<any>(null);
  const [updates, setUpdates] = useState<any>(null);
  const [members, setMembers] = useState<any[]>([]);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [orgName, setOrgName] = useState("");
  const [orgSlug, setOrgSlug] = useState("");
  const [memberEmail, setMemberEmail] = useState("");
  const [memberPassword, setMemberPassword] = useState("");
  const [memberRole, setMemberRole] = useState("analyst");

  const load = async () => {
    const nextSettings = await api("/settings");
    setSettings(nextSettings);
    setUpdates(await api("/settings/updates"));
    if (nextSettings.organization?.id) {
      try {
        setMembers(await api(`/orgs/${nextSettings.organization.id}/members`));
      } catch {
        setMembers([]);
      }
    }
  };

  useEffect(() => {
    load().catch((err) => setError(err.message));
  }, [orgId]);

  async function checkUpdates() {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const result = await api("/settings/updates/check", { method: "POST" });
      setUpdates(result);
      setMessage(result.message || "Проверка выполнена");
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function applyUpdate() {
    if (!confirm("Запросить обновление на хосте? Будет создан backup БД, затем rebuild и restart через systemd.")) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const result = await api("/settings/updates/apply", { method: "POST" });
      setMessage(result.message || "Обновление запрошено");
      await load();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function applyHardUpdate() {
    const target = updates?.latest_version || updates?.latest_tag || "latest";
    if (
      !confirm(
        `Hard update на ${target}?\n\nСбросит локальные правки tracked-файлов (git reset --hard / clean), checkout релиза и пересоберёт образы без кэша.\nДанные data/, backups/ и deploy/.env сохраняются.\n\nИспользуйте, если обычное обновление застряло или checkout ругается на local changes.`
      )
    ) {
      return;
    }
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const result = await api("/settings/updates/apply-hard", { method: "POST" });
      setMessage(result.message || "Hard update запрошен");
      await load();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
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
        body: JSON.stringify({ name: orgName, slug: orgSlug }),
      });
      setMessage("Организация создана");
      setOrgName("");
      setOrgSlug("");
      await refreshMe();
      await load();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function addMember(e: FormEvent) {
    e.preventDefault();
    if (!settings?.organization?.id) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await api(`/orgs/${settings.organization.id}/members`, {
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

  if (!settings) return <div>{error || "Загрузка…"}</div>;

  const progress = updates?.progress;
  const showProgress = Boolean(updates?.update_pending || (progress && !progress.done));
  const updateFailed = Boolean(progress?.done && (progress?.error || progress?.phase === "failed"));
  const canManageOrg = settings.role === "owner" || settings.role === "admin" || settings.user?.is_superadmin;

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-2xl font-semibold">Настройки</h1>
      </div>

      <div className="panel grid gap-3 p-4 text-sm sm:grid-cols-2">
        <div>
          <div className="text-xs uppercase tracking-wide text-slate-500">Приложение</div>
          <div className="mt-1 font-medium">{settings.application_name}</div>
          <div className="mt-1">
            Версия: <span className="font-mono">{settings.app_version}</span>
          </div>
          <div>БД: {settings.database_ok ? "доступна" : "ошибка"}</div>
          <div>
            Организация: <span className="font-medium">{settings.organization?.name || "—"}</span>
          </div>
          <div>Режим входа: {settings.auth_mode}</div>
        </div>
        <div>
          <div className="text-xs uppercase tracking-wide text-slate-500">Обновления</div>
          <div className="mt-1">
            Текущая: <span className="font-mono">{updates?.current_version || settings.app_version}</span>
          </div>
          <div>
            Доступная: <span className="font-mono">{updates?.latest_version || "—"}</span>
          </div>
          <div className="text-slate-600 dark:text-slate-400">{updates?.message || updates?.error || "Нажмите «Проверить обновления»"}</div>
        </div>
      </div>

      <div className="panel space-y-3 p-4">
        {showProgress && (
          <div className="rounded-md bg-paper-100 p-3 text-sm dark:bg-ink-800">
            Прогресс: {progress?.percent ?? 0}% · {progress?.phase || "queued"} — {progress?.message || "ожидание…"}
          </div>
        )}
        <div className="flex flex-wrap gap-2">
          <button className="btn-primary" disabled={busy} onClick={checkUpdates}>
            Проверить обновления
          </button>
          {updates?.update_available && (
            <button className="btn-primary" disabled={busy || updates?.update_pending} onClick={applyUpdate}>
              Обновить
            </button>
          )}
          <button
            className="btn-ghost"
            disabled={busy || updates?.update_pending || !(updates?.latest_version || updates?.latest_tag || updates?.configured)}
            onClick={applyHardUpdate}
            title="Принудительный reset + rebuild без кэша"
          >
            Hard update
          </button>
        </div>
        {updateFailed && (
          <div className="rounded-md bg-amber-50 p-3 text-sm text-amber-900 dark:bg-amber-950 dark:text-amber-100">
            Прошлый апдейт завершился с ошибкой. Нажмите Hard update или на хосте:{" "}
            <span className="font-mono">sudo /opt/weba/scripts/hard-update.sh</span>
          </div>
        )}
        {message && <div className="text-sm text-emerald-700">{message}</div>}
        {error && <div className="text-sm text-red-600">{error}</div>}
        <p className="text-xs text-slate-500">
          Обычное: <span className="font-mono">sudo /opt/weba/scripts/manual-update.sh</span>
          {" · "}
          Жёсткое: <span className="font-mono">sudo /opt/weba/scripts/hard-update.sh</span>
        </p>
      </div>

      {canManageOrg && (
        <div className="panel space-y-4 p-4">
          <div>
            <h2 className="font-medium">Участники организации</h2>
            <p className="text-sm text-slate-600 dark:text-slate-400">
              Пользователи видят только хосты своей организации.
            </p>
          </div>
          {!!members.length && (
            <ul className="space-y-1 text-sm">
              {members.map((item) => (
                <li key={item.user_id} className="flex justify-between gap-3 border-b border-paper-100 py-1 dark:border-ink-800">
                  <span>
                    {item.email} <span className="text-slate-500">({item.role})</span>
                  </span>
                </li>
              ))}
            </ul>
          )}
          <form className="grid gap-3 sm:grid-cols-2" onSubmit={addMember}>
            <label className="block text-sm">
              Email
              <input className="input mt-1" type="email" required value={memberEmail} onChange={(e) => setMemberEmail(e.target.value)} />
            </label>
            <label className="block text-sm">
              Пароль (для нового пользователя)
              <input
                className="input mt-1"
                type="password"
                name="weba-new-member-secret"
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
                Добавить участника
              </button>
            </div>
          </form>

          {(settings.user?.is_superadmin || settings.role === "owner") && (
            <form className="grid gap-3 border-t border-paper-100 pt-4 dark:border-ink-800 sm:grid-cols-2" onSubmit={createOrg}>
              <div className="sm:col-span-2">
                <h2 className="font-medium">Новая организация</h2>
              </div>
              <label className="block text-sm">
                Название
                <input className="input mt-1" required value={orgName} onChange={(e) => setOrgName(e.target.value)} />
              </label>
              <label className="block text-sm">
                Slug
                <input className="input mt-1" required value={orgSlug} onChange={(e) => setOrgSlug(e.target.value)} placeholder="acme" />
              </label>
              <div>
                <button className="btn-primary" disabled={busy} type="submit">
                  Создать организацию
                </button>
              </div>
            </form>
          )}
        </div>
      )}
    </div>
  );
}
