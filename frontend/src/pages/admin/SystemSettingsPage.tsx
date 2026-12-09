import { FormEvent, useEffect, useState } from "react";
import { Link } from "react-router-dom";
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
  const { can, orgId } = useAuth();
  const [settings, setSettings] = useState<any>(null);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [siemUrl, setSiemUrl] = useState("");
  const [siemToken, setSiemToken] = useState("");
  const [siemPath, setSiemPath] = useState("/api/v1/clickhouse-kql/events");
  const [siemDays, setSiemDays] = useState(1);
  const [siemVerify, setSiemVerify] = useState(false);

  const load = () =>
    api("/settings")
      .then((data) => {
        setSettings(data);
        const siem = data.siem || {};
        setSiemUrl(siem.base_url || "");
        setSiemPath(siem.events_path || "/api/v1/clickhouse-kql/events");
        setSiemDays(siem.default_days || 1);
        setSiemVerify(Boolean(siem.verify_tls));
        setSiemToken("");
      })
      .catch((err) => setError(err.message));

  useEffect(() => {
    load();
  }, [orgId]);

  async function saveSiem(e: FormEvent) {
    e.preventDefault();
    if (!can("settings.write")) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const body: Record<string, unknown> = {
        base_url: siemUrl.trim(),
        events_path: siemPath.trim() || "/api/v1/clickhouse-kql/events",
        verify_tls: siemVerify,
        default_days: Number(siemDays) || 1,
      };
      if (siemToken.trim()) body.token = siemToken.trim();
      const result = await api("/settings/siem", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      setMessage(result.configured ? "SIEM сохранён." : "Сохранено (URL или token ещё пустые).");
      setSiemToken("");
      await load();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  if (!settings) return <div>{error || "Загрузка…"}</div>;

  const storage = settings.storage || {};
  const siem = settings.siem || {};

  return (
    <div className="space-y-6">
      <div>
        <h1 className="page-title">Системные настройки</h1>
        <p className="page-subtitle">Состояние приложения, хранилища и интеграция с SIEM.</p>
      </div>

      {error && <div className="text-sm text-red-600">{error}</div>}
      {message && <div className="text-sm text-emerald-700">{message}</div>}

      <div className="grid gap-4 lg:grid-cols-2">
        <div className="panel space-y-2 p-4 text-sm">
          <h2 className="font-medium">Приложение</h2>
          <div>{settings.application_name}</div>
          <div>
            Версия: <span className="font-mono">{settings.app_version}</span>
          </div>
          <div>Режим входа: {settings.auth_mode}</div>
          <div>
            БД: {settings.database_ok ? <span className="text-emerald-700">доступна</span> : <span className="text-red-600">ошибка</span>}
          </div>
          {settings.catalog_notice && <p className="text-xs text-ink-600 dark:text-paper-300">{settings.catalog_notice}</p>}
        </div>

        <div className="panel space-y-2 p-4 text-sm">
          <h2 className="font-medium">Текущая организация</h2>
          <div className="font-medium">{settings.organization?.name || "—"}</div>
          <div className="font-mono text-xs">{settings.organization?.slug}</div>
          <div>
            Ваша роль: <span className="font-mono">{settings.role}</span>
          </div>
          {can("org.read") && (
            <Link className="btn-ghost mt-2 inline-flex" to="/admin/organizations">
              Управление организациями
            </Link>
          )}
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

      <form className="panel space-y-4 p-4" onSubmit={saveSiem}>
        <div>
          <h2 className="font-medium">Интеграция SIEM</h2>
          <p className="mt-1 text-sm text-ink-600 dark:text-paper-300">
            Запрос: <span className="font-mono text-xs">events | where eventsource_ipv4 == 'HOST_IP' | where receive_timestamp &gt; ago(Nd) | summarize by event_source_windows_event_event_id</span>
          </p>
          <p className="mt-1 text-sm text-ink-600 dark:text-paper-300">
            Вводите сами: <strong>SIEM URL</strong>, <strong>Bearer TOKEN</strong> (здесь); <strong>HOST_IP</strong> и{" "}
            <strong>дни (Nd)</strong> — на хосте / при загрузке.
          </p>
          <div className="mt-2 text-xs">
            Статус:{" "}
            {siem.configured ? (
              <span className="text-emerald-700">настроено</span>
            ) : (
              <span className="text-amber-700">не настроено</span>
            )}
            {siem.token_set ? " · token задан" : " · token не задан"}
          </div>
        </div>

        <div className="grid gap-3 md:grid-cols-2">
          <label className="text-sm md:col-span-2">
            SIEM URL <span className="text-ink-600">(обязательно вводите)</span>
            <input
              className="input mt-1 font-mono"
              placeholder="https://siem.tech:8082"
              value={siemUrl}
              onChange={(e) => setSiemUrl(e.target.value)}
              disabled={!can("settings.write")}
            />
          </label>
          <label className="text-sm md:col-span-2">
            Bearer TOKEN_ID <span className="text-ink-600">(обязательно вводите; оставьте пустым чтобы не менять)</span>
            <input
              className="input mt-1 font-mono"
              type="password"
              autoComplete="new-password"
              placeholder={siem.token_set ? "•••••••• (задан)" : "вставьте token"}
              value={siemToken}
              onChange={(e) => setSiemToken(e.target.value)}
              disabled={!can("settings.write")}
            />
          </label>
          <label className="text-sm md:col-span-2">
            API path <span className="text-ink-600">(если 404 — проверьте путь)</span>
            <input
              className="input mt-1 font-mono"
              placeholder="/api/v1/clickhouse-kql/events"
              value={siemPath}
              onChange={(e) => setSiemPath(e.target.value)}
              disabled={!can("settings.write")}
            />
            <div className="mt-1 font-mono text-xs text-ink-600">
              Итоговый URL: {(siemUrl || "").replace(/\/$/, "")}
              {siemPath || "/api/v1/clickhouse-kql/events"}
            </div>
          </label>
          <label className="text-sm">
            Дни по умолчанию (ago Nd)
            <input
              className="input mt-1"
              type="number"
              min={1}
              max={3650}
              value={siemDays}
              onChange={(e) => setSiemDays(Number(e.target.value))}
              disabled={!can("settings.write")}
            />
          </label>
          <label className="flex items-center gap-2 text-sm md:mt-6">
            <input
              type="checkbox"
              checked={siemVerify}
              onChange={(e) => setSiemVerify(e.target.checked)}
              disabled={!can("settings.write")}
            />
            Проверять TLS-сертификат SIEM
          </label>
        </div>

        {can("settings.write") && (
          <button className="btn-primary" type="submit" disabled={busy}>
            {busy ? "Сохранение…" : "Сохранить SIEM"}
          </button>
        )}
      </form>
    </div>
  );
}
