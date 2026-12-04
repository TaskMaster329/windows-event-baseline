import { useEffect, useState } from "react";
import { api } from "../../api";
import { useAuth } from "../../auth";

export default function UpdatesPage() {
  const { orgId, can } = useAuth();
  const [settings, setSettings] = useState<any>(null);
  const [updates, setUpdates] = useState<any>(null);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const canApply = can("updates.apply");

  const load = async () => {
    setSettings(await api("/settings"));
    setUpdates(await api("/settings/updates"));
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
    // Immediately drop stuck status like «90% · health — Waiting for health check».
    setUpdates((prev: any) =>
      prev
        ? {
            ...prev,
            update_pending: true,
            progress: {
              percent: 0,
              phase: "hard",
              message: "Сброс застрявшего прогресса…",
              done: false,
            },
          }
        : prev
    );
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

  if (!settings) return <div>{error || "Загрузка…"}</div>;

  const progress = updates?.progress;
  const showProgress = Boolean(updates?.update_pending || (progress && !progress.done));
  const updateFailed = Boolean(progress?.done && (progress?.error || progress?.phase === "failed"));
  const stuckProgress = Boolean(progress && !progress.done && !updates?.update_pending);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="page-title">Обновления</h1>
        <p className="page-subtitle">Проверка релизов и управление обновлением на хосте приложения.</p>
      </div>

      <div className="panel grid gap-3 p-4 text-sm sm:grid-cols-2">
        <div>
          <div className="text-xs uppercase tracking-wide text-ink-600">Текущая версия</div>
          <div className="mt-1 font-mono text-lg">{updates?.current_version || settings.app_version}</div>
        </div>
        <div>
          <div className="text-xs uppercase tracking-wide text-ink-600">Доступная версия</div>
          <div className="mt-1 font-mono text-lg">{updates?.latest_version || "—"}</div>
          <div className="mt-1 text-ink-600 dark:text-paper-300">{updates?.message || updates?.error || ""}</div>
        </div>
      </div>

      <div className="panel space-y-3 p-4">
        {showProgress && (
          <div className="rounded-md bg-paper-100 p-3 text-sm dark:bg-ink-800">
            Прогресс: {progress?.percent ?? 0}% · {progress?.phase || "queued"} — {progress?.message || "ожидание…"}
            {stuckProgress && (
              <div className="mt-1 text-amber-800 dark:text-amber-200">
                Похоже, прошлый апдейт застрял. Нажмите Hard update — статус будет сброшен.
              </div>
            )}
          </div>
        )}
        <div className="flex flex-wrap gap-2">
          <button className="btn-primary" disabled={busy} onClick={checkUpdates}>
            Проверить обновления
          </button>
          {canApply && updates?.update_available && (
            <button className="btn-primary" disabled={busy || updates?.update_pending} onClick={applyUpdate}>
              Обновить
            </button>
          )}
          {canApply && (
            <button
              className="btn-ghost"
              disabled={busy || !(updates?.latest_version || updates?.latest_tag || updates?.configured)}
              onClick={applyHardUpdate}
              title="Сбросит застрявший прогресс + reset/rebuild без кэша"
            >
              Hard update
            </button>
          )}
        </div>
        {updateFailed && (
          <div className="rounded-md bg-amber-50 p-3 text-sm text-amber-900 dark:bg-amber-950 dark:text-amber-100">
            Прошлый апдейт завершился с ошибкой. Нажмите Hard update или на хосте:{" "}
            <span className="font-mono">sudo /opt/weba/scripts/hard-update.sh</span>
          </div>
        )}
        {message && <div className="text-sm text-emerald-700 dark:text-emerald-400">{message}</div>}
        {error && <div className="text-sm text-red-600">{error}</div>}
        <p className="text-xs text-ink-600 dark:text-paper-300">
          Обычное: <span className="font-mono">sudo /opt/weba/scripts/manual-update.sh</span>
          {" · "}
          Жёсткое: <span className="font-mono">sudo /opt/weba/scripts/hard-update.sh</span>
        </p>
      </div>
    </div>
  );
}