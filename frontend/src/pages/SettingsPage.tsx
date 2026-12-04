import { useEffect, useState } from "react";
import { api } from "../api";

export default function SettingsPage() {
  const [settings, setSettings] = useState<any>(null);
  const [updates, setUpdates] = useState<any>(null);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const load = async () => {
    setSettings(await api("/settings"));
    setUpdates(await api("/settings/updates"));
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
      setMessage(result.message || "Обновление запрошено");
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
        </div>
        {message && <div className="text-sm text-emerald-700">{message}</div>}
        {error && <div className="text-sm text-red-600">{error}</div>}
        <p className="text-xs text-slate-500">
          Если кнопка недоступна: <span className="font-mono">sudo /opt/weba/scripts/manual-update.sh</span>
        </p>
      </div>
    </div>
  );
}
