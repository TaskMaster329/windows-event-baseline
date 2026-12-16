import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";

const PARALLEL_HOSTS = 4;

type Category = {
  id: string;
  title: string;
  clause: string;
  status: string;
  present_event_ids: number[];
  missing_event_ids: number[];
  notes?: string;
  orders?: string[];
};

function errorText(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed.message === "string") return parsed.message;
  } catch {
    /* detail was already plain text */
  }
  return raw;
}

export default function OacCompliancePage() {
  const { can } = useAuth();
  const [params] = useSearchParams();
  const hostId = params.get("host") || "";
  const runId = params.get("run") || "";
  const [data, setData] = useState<any>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [elapsed, setElapsed] = useState(0);
  const [progress, setProgress] = useState({ done: 0, total: 0 });
  const [windowDays, setWindowDays] = useState<number | null>(null);
  const [eventSource, setEventSource] = useState<"clickhouse" | "siem">("clickhouse");
  const [bulkNote, setBulkNote] = useState("");

  function compliancePath() {
    if (runId) return `/oac/compliance/analyses/${runId}`;
    if (hostId) return `/oac/compliance/hosts/${hostId}`;
    return "/oac/compliance";
  }

  useEffect(() => {
    setData(null);
    setError("");
    api(compliancePath())
      .then(setData)
      .catch((err) => setError(err.message));
  }, [hostId, runId]);

  useEffect(() => {
    if (!busy) {
      setElapsed(0);
      return;
    }
    const started = Date.now();
    const timer = window.setInterval(() => {
      setElapsed(Math.floor((Date.now() - started) / 1000));
    }, 250);
    return () => window.clearInterval(timer);
  }, [busy]);

  async function checkAllHosts() {
    setBusy(true);
    setBulkNote("");
    setProgress({ done: 0, total: 0 });
    try {
      const clickhouse = await api<{ default_days?: number; bulk_source?: string }>("/settings/clickhouse");
      const days = Math.min(3650, Math.max(1, Math.trunc(Number(clickhouse.default_days) || 7)));
      const source = clickhouse.bulk_source === "siem" ? "siem" : "clickhouse";
      setWindowDays(days);
      setEventSource(source);
      const hosts = await api<any[]>("/hosts");
      const ready = hosts.filter((host) => host.siem_host_ip && host.profiles?.length);
      const skipped = hosts.filter((host) => !host.siem_host_ip || !host.profiles?.length);
      setProgress({ done: 0, total: ready.length });
      let cursor = 0;
      let ok = 0;
      const failures: string[] = [];

      async function nextHost() {
        while (cursor < ready.length) {
          const index = cursor;
          cursor += 1;
          const host = ready[index];
          try {
            await api(source === "siem" ? "/siem/analyze" : "/clickhouse/analyze", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                host_id: host.id,
                host_ip: host.siem_host_ip,
                days,
                save_host_ip: false,
              }),
            });
            ok += 1;
          } catch (err) {
            failures.push(`${host.hostname}: ${errorText(err)}`);
          } finally {
            setProgress((prev) => ({ done: prev.done + 1, total: ready.length }));
          }
        }
      }

      const workers = Math.min(PARALLEL_HOSTS, ready.length);
      if (workers > 0) {
        await Promise.all(Array.from({ length: workers }, () => nextHost()));
      }
      setData(await api(compliancePath()));
      const skippedText = skipped.length
        ? ` Пропущены без IP или профиля: ${skipped.map((host: { hostname: string }) => host.hostname).join(", ")}.`
        : "";
      const failedText = failures.length ? ` Ошибки: ${failures.join("; ")}.` : "";
      const sourceName = source === "siem" ? "SIEM" : "ClickHouse";
      setBulkNote(`Проверено ${ok} из ${ready.length} за ${days} дн. из ${sourceName}.${skippedText}${failedText}`);
    } catch (err) {
      setBulkNote(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  async function saveHostRole(hostId: string, role: string) {
    setBulkNote("");
    try {
      await api(`/hosts/${hostId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ oac_role: role }),
      });
      setData(await api(compliancePath()));
    } catch (err) {
      setBulkNote(errorText(err));
    }
  }

  const hostRows = useMemo(() => data?.hosts || [], [data]);
  const categories: Category[] = useMemo(() => {
    if (Array.isArray(data?.categories)) return data.categories;
    return [];
  }, [data]);

  if (error) {
    return <div className="rounded-md bg-red-50 p-3 text-sm text-red-700 dark:bg-red-950 dark:text-red-200">{error}</div>;
  }
  if (!data) {
    return <div className="text-sm text-slate-500">Загрузка соответствия ОАЦ…</div>;
  }

  const isOrg = Array.isArray(data.hosts);
  const score = data.average_score ?? data.score;

  return (
    <div className={`space-y-6 ${busy ? "pb-24" : ""}`}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="page-title">Соответствие Приказам ОАЦ</h1>
          <p className="page-subtitle">
            Приказы №130 (2023) и №98 (2026), §3.1 для ОС. Оценка — доля Event ID из перечня, которые эта роль может
            выдать. 4609 в перечень не входит. Доменные Event ID требуются контроллеру и, отдельно, ПК в домене.
          </p>
          {!isOrg && (
            <label className="mt-2 block text-sm">
              Роль для сетки ОАЦ
              <select
                className="input mt-1 max-w-xs"
                value={data.oac_role || "standalone"}
                disabled={!can("hosts.write")}
                onChange={(e) => data.host_id && saveHostRole(data.host_id, e.target.value)}
              >
                <option value="domain_controller">Контроллер домена</option>
                <option value="domain_member">ПК в домене</option>
                <option value="standalone">ПК не в домене</option>
              </select>
            </label>
          )}
        </div>
        <div className="flex flex-wrap gap-2">
          {can("upload.run") && (
            <button className="btn-primary" type="button" disabled={busy} onClick={checkAllHosts}>
              {busy ? "Проверка…" : "Проверить все хосты"}
            </button>
          )}
          {(hostId || runId) && (
            <Link className="btn-ghost" to="/oac">
              Вся организация
            </Link>
          )}
          <Link className="btn-ghost" to="/matrix">
            Сводный режим
          </Link>
        </div>
      </div>

      <div className="panel space-y-3 p-4 text-sm">
        <div className="font-medium">Нормативные документы</div>
        <ul className="space-y-2">
          {(data.sources || data.catalog?.sources || []).map((src: any) => (
            <li key={src.id}>
              <a className="text-accent underline" href={src.url} target="_blank" rel="noreferrer">
                {src.title}
              </a>
              {src.note ? <span className="text-ink-600 dark:text-paper-300"> — {src.note}</span> : null}
            </li>
          ))}
        </ul>
        <div className="rounded-md bg-emerald-50 p-3 text-emerald-900 dark:bg-emerald-950 dark:text-emerald-100">
          {data.message || "Режим только чтение (read-only). Схемы PostgreSQL и baseline не трогаются."}
        </div>
      </div>

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <div className="stat-card">
          <div className="stat-card-label">Оценка ОАЦ</div>
          <div className="stat-card-value">{score == null ? "—" : `${score}%`}</div>
        </div>
        {isOrg ? (
          <>
            <div className="stat-card">
              <div className="stat-card-label">Хостов</div>
              <div className="stat-card-value">{data.host_count}</div>
            </div>
            <div className="stat-card">
              <div className="stat-card-label">С пробелами</div>
              <div className="stat-card-value text-red-700">{data.hosts_with_gaps}</div>
            </div>
            <div className="stat-card">
              <div className="stat-card-label">Проанализировано</div>
              <div className="stat-card-value">{data.analyzed_host_count}</div>
            </div>
          </>
        ) : (
          <>
            <div className="stat-card">
              <div className="stat-card-label">Попало Event ID</div>
              <div className="stat-card-value">
                {data.present_event_count ?? 0}
                <span className="text-base font-medium text-ink-600 dark:text-paper-300">
                  {" "}
                  / {data.required_event_count ?? 0}
                </span>
              </div>
            </div>
            <div className="stat-card">
              <div className="stat-card-label">Нет Event ID</div>
              <div className="stat-card-value text-red-700">{data.missing_event_count ?? 0}</div>
            </div>
            <div className="stat-card">
              <div className="stat-card-label">Хост / версия</div>
              <div className="stat-card-value text-base">
                {data.hostname || "—"}
                {data.version_number != null ? ` · v${data.version_number}` : ""}
              </div>
            </div>
          </>
        )}
      </div>

      {isOrg && (
        <div className="panel overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>Хост</th>
                <th>Роль</th>
                <th>Версия</th>
                <th>Оценка</th>
                <th>Event ID</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {hostRows.map((host: any) => (
                <tr key={host.host_id}>
                  <td className="font-medium">{host.hostname}</td>
                  <td>
                    <select
                      className="input py-1 text-sm"
                      value={host.oac_role || "standalone"}
                      disabled={busy || !can("hosts.write")}
                      onChange={(e) => saveHostRole(host.host_id, e.target.value)}
                    >
                      <option value="domain_controller">Контроллер домена</option>
                      <option value="domain_member">ПК в домене</option>
                      <option value="standalone">ПК не в домене</option>
                    </select>
                  </td>
                  <td className="font-mono text-sm">{host.version_number != null ? `v${host.version_number}` : "—"}</td>
                  <td className="font-mono">{host.score == null ? "—" : `${host.score}%`}</td>
                  <td className="font-mono text-sm">
                    {host.score == null
                      ? "—"
                      : `${host.present_event_count ?? 0} / ${host.required_event_count ?? 0}`}
                  </td>
                  <td className="text-right">
                    <Link className="text-sm text-accent underline" to={`/oac?host=${host.host_id}`}>
                      Детали
                    </Link>
                    {host.run_id && (
                      <>
                        {" · "}
                        <Link className="text-sm text-accent underline" to={`/analyses/${host.run_id}`}>
                          Анализ
                        </Link>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {!isOrg && categories.length > 0 && (
        <div className="panel overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>Категория §3.1</th>
                <th>Статус</th>
                <th>Есть Event ID</th>
                <th>Нет Event ID</th>
              </tr>
            </thead>
            <tbody>
              {categories.map((cat) => (
                <tr key={cat.id}>
                  <td>
                    <div className="font-medium">{cat.title}</div>
                    {cat.notes && <div className="mt-1 text-xs text-ink-600 dark:text-paper-300">{cat.notes}</div>}
                  </td>
                  <td>
                    <span
                      className={`rounded px-2 py-0.5 text-xs font-medium ${
                        cat.status === "covered"
                          ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-100"
                          : cat.status === "not_applicable"
                            ? "bg-paper-100 text-ink-600 dark:bg-ink-800 dark:text-paper-300"
                            : "bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-100"
                      }`}
                    >
                      {cat.status === "covered" ? "покрыто" : cat.status === "not_applicable" ? "не применяется" : "пробел"}
                    </span>
                  </td>
                  <td className="font-mono text-xs">{cat.present_event_ids?.join(", ") || "—"}</td>
                  <td className="font-mono text-xs text-ink-600 dark:text-paper-300">
                    {cat.missing_event_ids?.slice(0, 12).join(", ") || "—"}
                    {(cat.missing_event_ids?.length || 0) > 12 ? "…" : ""}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {bulkNote && <div className="text-sm text-ink-600 dark:text-paper-300">{bulkNote}</div>}

      {isOrg && hostRows[0]?.categories && (
        <p className="text-sm text-ink-600 dark:text-paper-300">
          Откройте «Детали» по хосту, чтобы увидеть покрытие каждой категории §3.1.
        </p>
      )}

      {busy && (
        <div
          className="fixed inset-x-0 bottom-0 z-40 border-t border-accent/40 bg-white/95 shadow-lift backdrop-blur dark:bg-ink-900/95"
          role="status"
          aria-live="polite"
        >
          <div className="h-1 overflow-hidden bg-paper-200 dark:bg-ink-700">
            <div className="query-status-bar" />
          </div>
          <div className="mx-auto flex max-w-3xl items-center justify-between gap-4 px-4 py-2.5">
            <div>
              <div className="text-sm font-medium">
                Запросы выполняются в {eventSource === "siem" ? "SIEM" : "ClickHouse"}
              </div>
              <div className="text-xs text-ink-600 dark:text-paper-300">
                Каждый хост — отдельный запрос, параллельно. Окно {windowDays ?? "…"} дн. из настроек ClickHouse.
                {progress.total > 0 ? ` Готово ${progress.done} из ${progress.total}.` : ""}
              </div>
            </div>
            <div className="font-mono text-sm tabular-nums text-ink-600 dark:text-paper-300">{elapsed} с</div>
          </div>
        </div>
      )}
    </div>
  );
}
