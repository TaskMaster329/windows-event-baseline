import { Fragment, useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import { getPlatform, platformLabel } from "../platform";

const PARALLEL_HOSTS = 4;

const ROLE_OPTIONS = {
  linux: [
    { value: "domain_controller", label: "Центральный сервер" },
    { value: "domain_member", label: "Узел в инфраструктуре" },
    { value: "standalone", label: "Автономный хост" },
  ],
  windows: [
    { value: "domain_controller", label: "Контроллер домена" },
    { value: "domain_member", label: "ПК в домене" },
    { value: "standalone", label: "ПК не в домене" },
  ],
} as const;

type OrgCard = "score" | "hosts" | "gaps" | "analyzed";
type HostCard = "score" | "present" | "missing" | "host";

type Category = {
  id: string;
  title: string;
  clause: string;
  status: string;
  present_event_ids: Array<number | string>;
  missing_event_ids: Array<number | string>;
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

function missingEventIds(host: { categories?: Category[] }): Array<number | string> {
  const ids = new Set<number | string>();
  for (const category of host.categories || []) {
    for (const eventId of category.missing_event_ids || []) ids.add(eventId);
  }
  return [...ids].sort((left, right) => String(left).localeCompare(String(right), "ru", { numeric: true }));
}

function hostHasGaps(host: { score?: number | null; missing_event_count?: number }): boolean {
  return host.score == null || (host.missing_event_count || 0) > 0;
}

export default function OacCompliancePage() {
  const { can } = useAuth();
  const platform = getPlatform();
  const roleOptions = ROLE_OPTIONS[platform];
  const [params] = useSearchParams();
  const hostId = params.get("host") || "";
  const runId = params.get("run") || "";
  const [data, setData] = useState<any>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [elapsed, setElapsed] = useState(0);
  const [progress, setProgress] = useState({ done: 0, total: 0 });
  const [windowDays, setWindowDays] = useState<number | null>(null);
  const [bulkNote, setBulkNote] = useState("");
  const [orgCard, setOrgCard] = useState<OrgCard | null>(null);
  const [hostCard, setHostCard] = useState<HostCard | null>(null);
  const resultRef = useRef<HTMLDivElement>(null);
  const navigate = useNavigate();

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
      const clickhouse = await api<{ default_days?: number }>("/settings/clickhouse");
      const days = Math.min(3650, Math.max(1, Math.trunc(Number(clickhouse.default_days) || 7)));
      setWindowDays(days);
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
            await api("/clickhouse/analyze", {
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
      setBulkNote(`Проверено ${ok} из ${ready.length} за ${days} дн. из ClickHouse.${skippedText}${failedText}`);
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

  function showOrgResult(card: OrgCard) {
    const next = orgCard === card ? null : card;
    setOrgCard(next);
    if (next) {
      window.setTimeout(() => resultRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }), 0);
    }
  }

  function showHostResult(card: HostCard) {
    if (card === "host" && data?.host_id) {
      navigate(`/hosts/${data.host_id}`);
      return;
    }
    const next = hostCard === card ? null : card;
    setHostCard(next);
    if (next) {
      window.setTimeout(() => resultRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }), 0);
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
  const visibleHosts = hostRows.filter((host: any) => {
    if (orgCard === "gaps") return hostHasGaps(host);
    if (orgCard === "analyzed") return host.score != null;
    return true;
  });
  const visibleCategories = categories.filter((category) => {
    if (hostCard === "present") return (category.present_event_ids || []).length > 0;
    if (hostCard === "missing") return (category.missing_event_ids || []).length > 0;
    return true;
  });
  const showHostEvents = orgCard === "score" || orgCard === "gaps";

  return (
    <div className={`space-y-6 ${busy ? "pb-24" : ""}`}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="page-title">Соответствие Приказам ОАЦ</h1>
          <p className="page-subtitle">
            {platform === "windows"
              ? `Приказы №130 (2023) и №98 (2026), §3.1 для Windows (${platformLabel()}). Оценка по Windows Event ID из уже загруженных анализов.`
              : `Приказы №130 (2023) и №98 (2026), §3.1 для Linux (${platformLabel()}). Оценка по привязанным правилам SIEM из ClickHouse.`}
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
                {roleOptions.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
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
        <button
          type="button"
          className={`stat-card w-full cursor-pointer text-left ${(isOrg ? orgCard === "score" : hostCard === "score") ? "ring-2 ring-accent" : ""}`}
          aria-pressed={isOrg ? orgCard === "score" : hostCard === "score"}
          onClick={() => (isOrg ? showOrgResult("score") : showHostResult("score"))}
        >
          <div className="stat-card-label">Оценка ОАЦ</div>
          <div className="stat-card-value">{score == null ? "—" : `${score}%`}</div>
        </button>
        {isOrg ? (
          <>
            <button
              type="button"
              className={`stat-card w-full cursor-pointer text-left ${orgCard === "hosts" ? "ring-2 ring-accent" : ""}`}
              aria-pressed={orgCard === "hosts"}
              onClick={() => showOrgResult("hosts")}
            >
              <div className="stat-card-label">Хостов</div>
              <div className="stat-card-value">{data.host_count}</div>
            </button>
            <button
              type="button"
              className={`stat-card w-full cursor-pointer text-left ${orgCard === "gaps" ? "ring-2 ring-accent" : ""}`}
              aria-pressed={orgCard === "gaps"}
              onClick={() => showOrgResult("gaps")}
            >
              <div className="stat-card-label">С пробелами</div>
              <div className="stat-card-value text-red-700">{data.hosts_with_gaps}</div>
            </button>
            <button
              type="button"
              className={`stat-card w-full cursor-pointer text-left ${orgCard === "analyzed" ? "ring-2 ring-accent" : ""}`}
              aria-pressed={orgCard === "analyzed"}
              onClick={() => showOrgResult("analyzed")}
            >
              <div className="stat-card-label">Проанализировано</div>
              <div className="stat-card-value">{data.analyzed_host_count}</div>
            </button>
          </>
        ) : (
          <>
            <button
              type="button"
              className={`stat-card w-full cursor-pointer text-left ${hostCard === "present" ? "ring-2 ring-accent" : ""}`}
              aria-pressed={hostCard === "present"}
              onClick={() => showHostResult("present")}
            >
              <div className="stat-card-label">Покрыто правил</div>
              <div className="stat-card-value">
                {data.present_event_count ?? 0}
                <span className="text-base font-medium text-ink-600 dark:text-paper-300">
                  {" "}
                  / {data.required_event_count ?? 0}
                </span>
              </div>
            </button>
            <button
              type="button"
              className={`stat-card w-full cursor-pointer text-left ${hostCard === "missing" ? "ring-2 ring-accent" : ""}`}
              aria-pressed={hostCard === "missing"}
              onClick={() => showHostResult("missing")}
            >
              <div className="stat-card-label">Нет правил</div>
              <div className="stat-card-value text-red-700">{data.missing_event_count ?? 0}</div>
            </button>
            <button
              type="button"
              className="stat-card w-full cursor-pointer text-left"
              onClick={() => showHostResult("host")}
            >
              <div className="stat-card-label">Хост / версия</div>
              <div className="stat-card-value text-base">
                {data.hostname || "—"}
                {data.version_number != null ? ` · v${data.version_number}` : ""}
              </div>
            </button>
          </>
        )}
      </div>

      {isOrg && (
        <div ref={resultRef} className="panel overflow-x-auto">
          {orgCard && (
            <div className="border-b border-paper-200 px-4 py-3 text-sm dark:border-ink-700">
              {orgCard === "score" && (
                <span>
                  Средняя оценка {score == null ? "—" : `${score}%`} по {data.analyzed_host_count} хостам с анализом.
                  Ниже оценка каждого хоста и правила корреляции, которых не хватает.
                </span>
              )}
              {orgCard === "hosts" && <span>Все хосты организации: {visibleHosts.length}.</span>}
              {orgCard === "gaps" && (
                <span>Хосты с пробелами: {visibleHosts.length}. Для каждого перечислены недостающие правила.</span>
              )}
              {orgCard === "analyzed" && <span>Хосты с загруженным анализом: {visibleHosts.length}.</span>}
            </div>
          )}
          <table className="data-table">
            <thead>
              <tr>
                <th>Хост</th>
                <th>Роль</th>
                <th>Версия</th>
                <th>Оценка</th>
                <th>Правила</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {visibleHosts.map((host: any) => {
                const missing = missingEventIds(host);
                return (
                  <Fragment key={host.host_id}>
                    <tr>
                      <td className="font-medium">
                        <Link className="text-accent underline" to={`/oac?host=${host.host_id}`}>
                          {host.hostname}
                        </Link>
                      </td>
                      <td>
                        <select
                          className="input py-1 text-sm"
                          value={host.oac_role || "standalone"}
                          disabled={busy || !can("hosts.write")}
                          onChange={(e) => saveHostRole(host.host_id, e.target.value)}
                        >
                          {roleOptions.map((opt) => (
                            <option key={opt.value} value={opt.value}>
                              {opt.label}
                            </option>
                          ))}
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
                    {showHostEvents && (
                      <tr>
                        <td colSpan={6} className="bg-paper-50 font-mono text-xs text-ink-600 dark:bg-ink-900 dark:text-paper-300">
                          {missing.length ? `Нет правил: ${missing.join(", ")}` : "Недостающих правил нет."}
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
              {!visibleHosts.length && (
                <tr>
                  <td colSpan={6} className="text-sm text-ink-600 dark:text-paper-300">
                    В этой выборке хостов нет.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {!isOrg && categories.length > 0 && (
        <div ref={resultRef} className="panel overflow-x-auto">
          {hostCard && hostCard !== "host" && (
            <div className="border-b border-paper-200 px-4 py-3 text-sm dark:border-ink-700">
              {hostCard === "score" && (
                <span>
                  Оценка {score == null ? "—" : `${score}%`}: {data.present_event_count ?? 0} из{" "}
                  {data.required_event_count ?? 0} правил.
                </span>
              )}
              {hostCard === "present" && (
                <span>
                  Найденные правила:{" "}
                  {[...new Set(categories.flatMap((category) => category.present_event_ids || []))].sort((a, b) => String(a).localeCompare(String(b), "ru", { numeric: true })).join(", ") || "нет"}
                </span>
              )}
              {hostCard === "missing" && (
                <span>
                  Недостающие правила:{" "}
                  {[...new Set(categories.flatMap((category) => category.missing_event_ids || []))].sort((a, b) => String(a).localeCompare(String(b), "ru", { numeric: true })).join(", ") || "нет"}
                </span>
              )}
            </div>
          )}
          <table className="data-table">
            <thead>
              <tr>
                <th>Категория §3.1</th>
                <th>Статус</th>
                <th>Найдено</th>
                <th>Нет</th>
              </tr>
            </thead>
            <tbody>
              {visibleCategories.map((cat) => (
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
                          : cat.status === "not_applicable" || cat.status === "not_bound"
                            ? "bg-paper-100 text-ink-600 dark:bg-ink-800 dark:text-paper-300"
                            : "bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-100"
                      }`}
                    >
                      {cat.status === "covered"
                        ? "покрыто"
                        : cat.status === "not_applicable"
                          ? "не применяется"
                          : cat.status === "not_bound"
                            ? "привязка не задана"
                            : "пробел"}
                    </span>
                  </td>
                  <td className="font-mono text-xs">{cat.present_event_ids?.join(", ") || "—"}</td>
                  <td className="font-mono text-xs text-ink-600 dark:text-paper-300">
                    {hostCard === "missing"
                      ? cat.missing_event_ids?.join(", ") || "—"
                      : `${cat.missing_event_ids?.slice(0, 12).join(", ") || "—"}${(cat.missing_event_ids?.length || 0) > 12 ? "…" : ""}`}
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
                Запросы выполняются в ClickHouse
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
