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
  const [chUrl, setChUrl] = useState("");
  const [chUser, setChUser] = useState("");
  const [chPassword, setChPassword] = useState("");
  const [chDatabase, setChDatabase] = useState("siem");
  const [chTable, setChTable] = useState("events");
  const [chDays, setChDays] = useState(7);
  const [chVerify, setChVerify] = useState(false);
  const [chTenant, setChTenant] = useState("");

  const load = () =>
    api("/settings")
      .then((data) => {
        setSettings(data);
        const ch = data.clickhouse || {};
        setChUrl(ch.base_url || "");
        setChUser(ch.username || "");
        setChDatabase(ch.database || "siem");
        setChTable(ch.table || "events");
        setChDays(ch.default_days || 7);
        setChVerify(Boolean(ch.verify_tls));
        setChTenant(ch.tenant_id || "");
        setChPassword("");
      })
      .catch((err) => setError(err.message));

  useEffect(() => {
    load();
  }, [orgId]);

  async function saveClickHouse(e: FormEvent) {
    e.preventDefault();
    if (!can("settings.write")) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const body: Record<string, unknown> = {
        base_url: chUrl.trim(),
        username: chUser.trim(),
        database: chDatabase.trim() || "siem",
        table: chTable.trim() || "events",
        verify_tls: chVerify,
        default_days: Number(chDays) || 7,
        tenant_id: chTenant.trim(),
        bulk_source: "clickhouse",
      };
      if (chPassword) body.password = chPassword;
      const result = await api("/settings/clickhouse", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      setMessage(result.configured ? "ClickHouse сохранён." : "Сохранено (URL или пользователь ещё пустые).");
      setChPassword("");
      await load();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function testClickHouse() {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const result = await api("/clickhouse/test", { method: "POST" });
      setMessage(result.version ? `ClickHouse доступен, версия ${result.version}.` : "ClickHouse доступен.");
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  if (!settings) return <div>{error || "Загрузка…"}</div>;

  const storage = settings.storage || {};
  const clickhouse = settings.clickhouse || {};

  return (
    <div className="space-y-6">
      <div>
        <h1 className="page-title">Системные настройки</h1>
        <p className="page-subtitle">Состояние приложения, хранилища и ClickHouse.</p>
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

      <form className="panel space-y-4 p-4" onSubmit={saveClickHouse}>
        <div>
          <h2 className="font-medium">ClickHouse</h2>
          <p className="mt-1 text-sm text-ink-600 dark:text-paper-300">
            Единственное подключение. Запрос к <span className="font-mono">siem.events</span> считает{" "}
            <span className="font-mono">log_source_siem_fields_siem_correlation_info_rule_name</span> по{" "}
            <span className="font-mono">eventsource_ipv4</span> за N дней по правилам из Каталога событий. Пользователь в
            ClickHouse — только SELECT.
          </p>
          <div className="mt-2 text-xs">
            Статус:{" "}
            {clickhouse.configured ? (
              <span className="text-emerald-700">настроено</span>
            ) : (
              <span className="text-amber-700">не настроено</span>
            )}
            {clickhouse.password_set ? " · пароль задан" : " · пароль не задан"}
            {clickhouse.tenant_id ? " · tenant задан" : " · tenant не задан"}
          </div>
        </div>

        <div className="grid gap-3 md:grid-cols-2">
          <label className="text-sm md:col-span-2">
            URL HTTP-интерфейса
            <input
              className="input mt-1 font-mono"
              placeholder="http://10.1.2.3:8123"
              value={chUrl}
              onChange={(e) => setChUrl(e.target.value)}
              disabled={!can("settings.write")}
            />
          </label>
          <label className="text-sm">
            Пользователь
            <input
              className="input mt-1 font-mono"
              value={chUser}
              onChange={(e) => setChUser(e.target.value)}
              disabled={!can("settings.write")}
              autoComplete="off"
            />
          </label>
          <label className="text-sm">
            Пароль <span className="text-ink-600">(пустое поле не меняет сохранённый)</span>
            <input
              className="input mt-1 font-mono"
              type="password"
              autoComplete="new-password"
              placeholder={clickhouse.password_set ? "•••••••• (задан)" : ""}
              value={chPassword}
              onChange={(e) => setChPassword(e.target.value)}
              disabled={!can("settings.write")}
            />
          </label>
          <label className="text-sm">
            База
            <input
              className="input mt-1 font-mono"
              value={chDatabase}
              onChange={(e) => setChDatabase(e.target.value)}
              disabled={!can("settings.write")}
            />
          </label>
          <label className="text-sm">
            Таблица
            <input
              className="input mt-1 font-mono"
              value={chTable}
              onChange={(e) => setChTable(e.target.value)}
              disabled={!can("settings.write")}
            />
          </label>
          <label className="text-sm md:col-span-2">
            Tenant ID <span className="text-ink-600">(один раз; перед SELECT выполняется SET SL_tenant_id)</span>
            <input
              className="input mt-1 font-mono"
              value={chTenant}
              onChange={(e) => setChTenant(e.target.value)}
              disabled={!can("settings.write")}
              autoComplete="off"
            />
          </label>
          <label className="text-sm">
            Дни по умолчанию
            <input
              className="input mt-1"
              type="number"
              min={1}
              max={3650}
              value={chDays}
              onChange={(e) => setChDays(Number(e.target.value))}
              disabled={!can("settings.write")}
            />
          </label>
          <label className="flex items-center gap-2 text-sm md:mt-6">
            <input
              type="checkbox"
              checked={chVerify}
              onChange={(e) => setChVerify(e.target.checked)}
              disabled={!can("settings.write")}
            />
            Проверять TLS-сертификат
          </label>
        </div>

        {can("settings.write") && (
          <div className="flex flex-wrap gap-2">
            <button className="btn-primary" type="submit" disabled={busy}>
              {busy ? "Сохранение…" : "Сохранить ClickHouse"}
            </button>
            <button className="btn-ghost" type="button" disabled={busy || !clickhouse.configured} onClick={testClickHouse}>
              Проверить соединение
            </button>
          </div>
        )}
      </form>
    </div>
  );
}
