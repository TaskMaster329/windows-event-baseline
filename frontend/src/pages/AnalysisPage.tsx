import { useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, downloadUrl, scoreLabel, severityClass, statusClass } from "../api";
import { useAuth } from "../auth";
import OacButton from "../components/OacButton";

const TABS = [
  { id: "overview", label: "Обзор" },
  { id: "events", label: "События" },
  { id: "diff", label: "Diff" },
  { id: "recommendations", label: "Рекомендации" },
  { id: "export", label: "Экспорт" },
  { id: "oac", label: "Приказы ОАЦ" },
] as const;

type TabId = (typeof TABS)[number]["id"];

export default function AnalysisPage() {
  const { can } = useAuth();
  const { id } = useParams();
  const [run, setRun] = useState<any>(null);
  const [tab, setTab] = useState<TabId>("overview");
  const [statusFilter, setStatusFilter] = useState("missing");
  const [baseId, setBaseId] = useState("");
  const [manualDiff, setManualDiff] = useState<any>(null);
  const [versions, setVersions] = useState<any[]>([]);
  const [error, setError] = useState("");

  useEffect(() => {
    api(`/analyses/${id}`)
      .then((data) => {
        setRun(data);
        api(`/analyses?host_id=${data.host_id}`).then(setVersions).catch(() => undefined);
      })
      .catch((err) => setError(err.message));
  }, [id]);

  const events = useMemo(() => {
    const items = run?.events || [];
    if (statusFilter === "all") return items;
    if (statusFilter === "critical_missing") {
      return items.filter((item: any) => item.status === "missing" && item.severity === "critical" && item.mandatory);
    }
    return items.filter((item: any) => item.status === statusFilter);
  }, [run, statusFilter]);

  async function compare() {
    if (!baseId) return;
    const diff = await api(`/analyses/${id}/diff?base_run_id=${baseId}`);
    setManualDiff(diff);
  }

  if (error) return <div className="text-red-600">{error}</div>;
  if (!run) return <div>Загрузка…</div>;

  const diff = manualDiff || run.diff;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="page-title">
            {run.hostname} · v{run.version_number}
          </h1>
          <p className="page-subtitle">
            {new Date(run.analyzed_at).toLocaleString()} · профили: {(run.profile_codes || []).join(", ")}
            {run.file_count > 1 ? ` · файлов: ${run.file_count}` : ""}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <OacButton to={`/oac?run=${run.id}`} className="btn-primary" />
          <Link className="btn-ghost" to={`/hosts/${run.host_id}`}>
            К хосту
          </Link>
        </div>
      </div>

      <div className="tabs">
        {TABS.map((t) => (
          <button key={t.id} type="button" className={`tab ${tab === t.id ? "tab-active" : ""}`} onClick={() => setTab(t.id)}>
            {t.label}
          </button>
        ))}
      </div>

      {tab === "overview" && (
        <>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
            {[
              ["Score", scoreLabel(run.compliance_score)],
              ["Present", run.present_count],
              ["Missing", run.missing_count],
              ["Critical Missing", run.critical_missing],
              ["Unknown", run.unknown_count],
            ].map(([label, value]) => (
              <div key={String(label)} className="stat-card">
                <div className="stat-card-label">{label}</div>
                <div className={`stat-card-value ${label === "Critical Missing" ? "text-red-700" : ""}`}>{value}</div>
              </div>
            ))}
          </div>
          {run.critical_missing > 0 && (
            <div className="rounded-lg border border-red-300 bg-red-50 p-4 text-sm text-red-800 dark:border-red-900 dark:bg-red-950 dark:text-red-100">
              Есть Critical Missing. Высокий Compliance Score не отменяет этот пробел. Статус: {run.compliance_status}.
            </div>
          )}
          {!!(run.source_files || []).length && (
            <div className="panel p-4">
              <h2 className="mb-2 font-medium">Исходные CSV</h2>
              <ul className="space-y-1 text-sm font-mono">
                {run.source_files.map((item: any) => (
                  <li key={`${item.index}-${item.filename}`}>
                    {item.index}. {item.filename} · строк {item.row_count} · уникальных ID {item.unique_event_count}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {!!run.import_errors?.length && (
            <div className="panel p-4">
              <h2 className="mb-3 font-medium">Ошибки импорта CSV</h2>
              <ul className="space-y-1 text-sm">
                {run.import_errors.map((item: any, index: number) => (
                  <li key={index}>
                    Строка {item.line}: {item.message}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </>
      )}

      {tab === "events" && (
        <div className="panel p-4">
          <div className="mb-3 flex flex-wrap gap-2">
            {["missing", "critical_missing", "present", "unknown", "out_of_baseline", "not_applicable", "all"].map((value) => (
              <button
                key={value}
                type="button"
                className={`badge ${statusFilter === value ? "bg-accent text-white" : "bg-paper-100 dark:bg-ink-800"}`}
                onClick={() => setStatusFilter(value)}
              >
                {value}
              </button>
            ))}
          </div>
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Event ID</th>
                  <th>Channel</th>
                  <th>Name</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {events.map((item: any) => (
                  <tr
                    key={item.id}
                    className={
                      item.severity === "critical" && item.status === "missing" ? "bg-red-50/80 dark:bg-red-950/30" : ""
                    }
                  >
                    <td className="font-mono">{item.event_id}</td>
                    <td>{item.channel || "—"}</td>
                    <td>{item.name}</td>
                    <td>
                      <span className={`badge ${severityClass[item.severity] || ""}`}>{item.severity || "—"}</span>
                    </td>
                    <td>
                      <span className={`badge ${statusClass[item.status] || ""}`}>{item.status}</span>
                    </td>
                    <td className="max-w-md">
                      <div className="text-ink-600 dark:text-paper-300">{item.absence_impact || item.description}</div>
                      {item.audit_recommendation && <div className="mt-1 text-xs">{item.audit_recommendation}</div>}
                      {item.doc_url && (
                        <a className="mt-1 inline-block text-xs text-accent hover:underline" href={item.doc_url} target="_blank" rel="noreferrer">
                          Документация
                        </a>
                      )}
                      {item.ambiguity && <div className="mt-1 text-xs text-slate-600">{item.ambiguity_note}</div>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === "diff" && (
        <div className="panel p-4">
          <div className="mb-3 flex flex-wrap gap-2">
            <select className="input max-w-xs" value={baseId} onChange={(e) => setBaseId(e.target.value)}>
              <option value="">Предыдущая автоматически</option>
              {versions
                .filter((item) => item.id !== run.id)
                .map((item) => (
                  <option key={item.id} value={item.id}>
                    v{item.version_number} · {scoreLabel(item.compliance_score)}
                  </option>
                ))}
            </select>
            <button type="button" className="btn-ghost" onClick={compare}>
              Сравнить
            </button>
          </div>
          {diff ? (
            <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
              {[
                ["NEW EVENTS", diff.new_events],
                ["REMOVED EVENTS", diff.removed_events],
                ["NEW GAPS", diff.new_gaps],
                ["RESOLVED GAPS", diff.resolved_gaps],
                ["REGRESSIONS", diff.regressions],
                ["IMPROVEMENTS", diff.improvements],
              ].map(([title, items]) => (
                <div key={String(title)} className="rounded-md border border-paper-200 p-3 dark:border-ink-700">
                  <div className="mb-2 text-xs font-semibold uppercase tracking-wide">{title}</div>
                  <ul className="space-y-1 text-sm">
                    {(items || []).slice(0, 20).map((item: any, index: number) => (
                      <li key={`${title}-${index}`}>
                        <span className="font-mono">{item.event_id}</span>
                        {item.channel ? <span className="text-ink-600"> {item.channel}</span> : null} {item.name || ""}
                      </li>
                    ))}
                    {!(items || []).length && <li className="text-ink-600">Нет</li>}
                  </ul>
                </div>
              ))}
            </div>
          ) : (
            <div className="text-sm text-ink-600">Нет предыдущей версии для сравнения.</div>
          )}
          {diff?.baseline_changed && (
            <div className="mt-3 rounded-md bg-amber-50 p-3 text-sm text-amber-900 dark:bg-amber-950 dark:text-amber-100">
              Эталон изменился. Изменения Baseline показаны отдельно и не смешиваются с фактом наличия событий в CSV.
            </div>
          )}
        </div>
      )}

      {tab === "recommendations" && (
        <div className="panel p-4">
          <ul className="space-y-2 text-sm">
            {(run.recommendations || []).slice(0, 50).map((item: any) => (
              <li key={item.id}>
                <span className="badge bg-paper-100 dark:bg-ink-800">{item.category}</span>{" "}
                <span className="font-mono">Event {item.event_id}</span>: {item.text}
              </li>
            ))}
            {!run.recommendations?.length && <li className="text-ink-600">Нет рекомендаций</li>}
          </ul>
        </div>
      )}

      {tab === "export" && (
        <div className="panel p-4">
          {can("analyses.export") ? (
            <div className="flex flex-wrap gap-2">
              {["html", "pdf", "csv", "json", "xlsx"].map((fmt) => (
                <button key={fmt} type="button" className="btn-ghost" onClick={() => downloadUrl(`/analyses/${run.id}/export/${fmt}`)}>
                  {fmt.toUpperCase()}
                </button>
              ))}
            </div>
          ) : (
            <p className="text-sm text-ink-600">Нет права analyses.export</p>
          )}
        </div>
      )}

      {tab === "oac" && (
        <div className="panel space-y-3 p-4 text-sm">
          <p>
            Оценка покрытия Приказов ОАЦ №130 / №98 (§3.1 ОС) по Event ID этой версии анализа. База данных не
            изменяется.
          </p>
          <OacButton to={`/oac?run=${run.id}`} className="btn-primary" />
        </div>
      )}
    </div>
  );
}