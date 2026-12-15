import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api";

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

export default function OacCompliancePage() {
  const [params] = useSearchParams();
  const hostId = params.get("host") || "";
  const runId = params.get("run") || "";
  const [data, setData] = useState<any>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    const path = runId
      ? `/oac/compliance/analyses/${runId}`
      : hostId
        ? `/oac/compliance/hosts/${hostId}`
        : "/oac/compliance";
    setData(null);
    setError("");
    api(path)
      .then(setData)
      .catch((err) => setError(err.message));
  }, [hostId, runId]);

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
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="page-title">Соответствие Приказам ОАЦ</h1>
          <p className="page-subtitle">
            Приказы №130 (2023) и №98 (2026), §3.1 для ОС. Оценка — доля найденных Event ID из перечня, а не доля
            категорий. База данных и baseline не изменяются.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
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
                          : "bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-100"
                      }`}
                    >
                      {cat.status === "covered" ? "покрыто" : "пробел"}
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

      {isOrg && hostRows[0]?.categories && (
        <p className="text-sm text-ink-600 dark:text-paper-300">
          Откройте «Детали» по хосту, чтобы увидеть покрытие каждой категории §3.1.
        </p>
      )}
    </div>
  );
}
