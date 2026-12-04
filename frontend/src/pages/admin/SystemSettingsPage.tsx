import { FormEvent, useEffect, useState } from "react";
import { api } from "../../api";
import { useAuth } from "../../auth";

function formatBytes(n: number) {
  if (!n) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v.toFixed(1)} ${units[i]}`;
}

export default function SystemSettingsPage() {
  const { refreshMe, can, orgId } = useAuth();
  const [settings, setSettings] = useState<any>(null);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [orgName, setOrgName] = useState("");
  const [orgSlug, setOrgSlug] = useState("");

  useEffect(() => {
    api("/settings")
      .then(setSettings)
      .catch((err) => setError(err.message));
  }, [orgId]);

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
      setSettings(await api("/settings"));
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  if (!settings) return <div>{error || "Загрузка…"}</div>;

  const storage = settings.storage || {};

  return (
    <div className="space-y-6">
      <div>
        <h1 className="page-title">Системные настройки</h1>
        <p className="page-subtitle">Состояние приложения, хранилища и организации.</p>
      </div>

      {message && <div className="text-sm text-emerald-700 dark:text-emerald-400">{message}</div>}
      {error && <div className="text-sm text-red-600">{error}</div>}

      <div className="grid gap-4 lg:grid-cols-2">
        <div className="panel space-y-2 p-4 text-sm">
          <h2 className="font-medium">Приложение</h2>
          <div>{settings.application_name}</div>
          <div>
            Версия: <span className="font-mono">{settings.app_version}</span>
          </div>
          <div>Режим входа: {settings.auth_mode}</div>
          <div>БД: {settings.database_ok ? <span className="text-emerald-700">доступна</span> : <span className="text-red-600">ошибка</span>}</div>
          {settings.catalog_notice && (
            <p className="text-xs text-ink-600 dark:text-paper-300">{settings.catalog_notice}</p>
          )}
        </div>

        <div className="panel space-y-2 p-4 text-sm">
          <h2 className="font-medium">Организация</h2>
          <div className="font-medium">{settings.organization?.name || "—"}</div>
          <div className="font-mono text-xs">{settings.organization?.slug}</div>
          <div>
            Ваша роль: <span className="font-mono">{settings.role}</span>
          </div>
        </div>

        <div className="panel space-y-2 p-4 text-sm lg:col-span-2">
          <h2 className="font-medium">Хранилище</h2>
          <div className="grid gap-2 sm:grid-cols-3">
            <div>
              <div className="text-xs text-ink-600">Данные</div>
              <div className="font-mono">{formatBytes(storage.data_bytes)}</div>
              <div className="truncate text-xs text-ink-600">{storage.data_dir}</div>
            </div>
            <div>
              <div className="text-xs text-ink-600">Загрузки</div>
              <div className="font-mono">{formatBytes(storage.uploads_bytes)}</div>
            </div>
            <div>
              <div className="text-xs text-ink-600">Бэкапы</div>
              <div className="font-mono">{formatBytes(storage.backups_bytes)}</div>
              <div className="truncate text-xs text-ink-600">{storage.backup_dir}</div>
            </div>
          </div>
        </div>
      </div>

      {can("org.create") && (
        <form className="panel grid gap-3 p-4 sm:grid-cols-2" onSubmit={createOrg}>
          <h2 className="font-medium sm:col-span-2">Новая организация</h2>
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
  );
}