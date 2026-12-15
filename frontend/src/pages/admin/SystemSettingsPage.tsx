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
  const [chUrl, setChUrl] = useState("");
  const [chUser, setChUser] = useState("");
  const [chPassword, setChPassword] = useState("");
  const [chDatabase, setChDatabase] = useState("siem");
  const [chTable, setChTable] = useState("events");
  const [chDays, setChDays] = useState(7);
  const [chVerify, setChVerify] = useState(false);
  const [chTenant, setChTenant] = useState("");
  const [chBulkSource, setChBulkSource] = useState<"clickhouse" | "siem">("clickhouse");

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
        const ch = data.clickhouse || {};
        setChUrl(ch.base_url || "");
        setChUser(ch.username || "");
        setChDatabase(ch.database || "siem");
        setChTable(ch.table || "events");
        setChDays(ch.default_days || 7);
        setChVerify(Boolean(ch.verify_tls));
        setChTenant(ch.tenant_id || "");
        setChBulkSource(ch.bulk_source === "siem" ? "siem" : "clickhouse");
        setChPassword("");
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
        bulk_source: chBulkSource,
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
  const siem = settings.siem || {};
  const clickhouse = settings.clickhouse || {};

  return (
    <div className="space-y-6">
      <div>
        <h1 className="page-title">Системные настройки</h1>
        <p className="page-subtitle">Состояние приложения, хранилища, SIEM и ClickHouse.</p>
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

      <form className="panel space-y-4 p-4" onSubmit={saveClickHouse}>
        <div>
          <h2 className="font-medium">ClickHouse</h2>
          <p className="mt-1 text-sm text-ink-600 dark:text-paper-300">
            Прямой запрос к <span className="font-mono">siem.events</span>: Event ID, count() и{" "}
            <span className="font-mono">parsinginfo_isparsed</span> по <span className="font-mono">eventsource_ipv4</span>{" "}
            за N дней. <span className="font-mono">false</span> — событие ненормализовано. Пользователь в ClickHouse —
            только SELECT.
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
          <fieldset className="text-sm md:col-span-2">
            <legend>Проверка всех хостов берёт события из</legend>
            <div className="mt-2 flex flex-wrap gap-4">
              <label className="flex items-center gap-2">
                <input
                  type="radio"
                  name="bulk-source"
                  checked={chBulkSource === "clickhouse"}
                  onChange={() => setChBulkSource("clickhouse")}
                  disabled={!can("settings.write")}
                />
                ClickHouse
              </label>
              <label className="flex items-center gap-2">
                <input
                  type="radio"
                  name="bulk-source"
                  checked={chBulkSource === "siem"}
                  onChange={() => setChBulkSource("siem")}
                  disabled={!can("settings.write")}
                />
                SIEM
              </label>
            </div>
            <p className="mt-1 text-xs text-ink-600 dark:text-paper-300">
              Окно дней для этой проверки — поле «Дни по умолчанию» выше. Сохраняется кнопкой «Сохранить ClickHouse».
            </p>
          </fieldset>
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
