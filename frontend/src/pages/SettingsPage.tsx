import { useEffect, useState } from "react";
import { api } from "../api";

export default function SettingsPage() {
  const [settings, setSettings] = useState<any>(null);
  const [updates, setUpdates] = useState<any>(null);
  const [audit, setAudit] = useState<any[]>([]);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const load = async () => {
    setSettings(await api("/settings"));
    setUpdates(await api("/settings/updates"));
    setAudit(await api("/audit"));
  };

  useEffect(() => {
    load().catch((err) => setError(err.message));
  }, []);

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
      setMessage(result.result?.message || "Обновление применено");
      await load();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  if (!settings) return <div>{error || "Загрузка…"}</div>;

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-2xl font-semibold">Настройки</h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">Информация о приложении, хранилище и управление обновлениями.</p>
      </div>
      <div className="grid gap-4 xl:grid-cols-2">
        <div className="panel space-y-2 p-4 text-sm">
          <h2 className="font-medium">Application Information</h2>
          <div>{settings.application_name}</div>
          <div>Версия: <span className="font-mono">{settings.app_version}</span></div>
          <div>Репозиторий: {settings.github_repo || "не задан (GITHUB_REPO)"}</div>
          <div>Auth mode: {settings.auth_mode} (LDAP/AD можно подключить позже)</div>
          <div>БД: {settings.database_ok ? "доступна" : "ошибка"}</div>
          <div className="text-slate-500">{settings.catalog_notice}</div>
        </div>
        <div className="panel space-y-2 p-4 text-sm">
          <h2 className="font-medium">Storage / Backup</h2>
          <div>Data: {settings.storage.data_dir}</div>
          <div>Backups: {settings.storage.backup_dir}</div>
          <div>Uploads: {settings.storage.uploads_bytes} bytes</div>
          <div>Backups size: {settings.storage.backups_bytes} bytes</div>
        </div>
      </div>
      <div className="panel space-y-3 p-4">
        <h2 className="font-medium">Update Management</h2>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Кнопка ниже — штатный путь. Если apply упал:{" "}
          <span className="font-mono">sudo /opt/weba/scripts/manual-update.sh</span>
        </p>
        <div className="text-sm">
          Текущая версия: <span className="font-mono">{updates?.current_version}</span>
        </div>
        <div className="text-sm">
          Последняя доступная: <span className="font-mono">{updates?.latest_version || "—"}</span>
        </div>
        <div className="text-sm">Дата релиза: {updates?.published_at || "—"}</div>
        <div className="text-sm">Статус: {updates?.message || updates?.error || "не проверялось"}</div>
        {updates?.update_pending && <div className="text-sm text-amber-700">Запрос обновления ожидает host apply…</div>}
        {updates?.progress && (
          <div className="rounded-md bg-paper-100 p-3 text-sm dark:bg-ink-800">
            Прогресс: {updates.progress.percent}% · {updates.progress.phase} — {updates.progress.message}
          </div>
        )}
        {updates?.release_notes && (
          <pre className="max-h-48 overflow-auto rounded-md bg-paper-100 p-3 text-xs dark:bg-ink-800">{updates.release_notes}</pre>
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
        </div>
        {message && <div className="text-sm text-emerald-700">{message}</div>}
        {error && <div className="text-sm text-red-600">{error}</div>}
        <div className="pt-2">
          <h3 className="mb-2 text-sm font-medium">История обновлений</h3>
          <ul className="space-y-1 text-sm">
            {(updates?.history || []).map((item: any) => (
              <li key={item.id}>
                {new Date(item.requested_at).toLocaleString()} · {item.from_version} → {item.to_version} · {item.status}
              </li>
            ))}
            {!updates?.history?.length && <li className="text-slate-500">Пока пусто</li>}
          </ul>
        </div>
      </div>
      <div className="panel p-4">
        <h2 className="mb-3 font-medium">Logging / Audit</h2>
        <ul className="space-y-1 text-sm">
          {audit.map((item) => (
            <li key={item.id}>
              {new Date(item.created_at).toLocaleString()} · {item.action}
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
