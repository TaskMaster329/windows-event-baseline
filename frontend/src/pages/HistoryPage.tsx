import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, scoreLabel, statusClass } from "../api";
import OacButton from "../components/OacButton";

export default function HistoryPage() {
  const [runs, setRuns] = useState<any[]>([]);
  const [error, setError] = useState("");

  useEffect(() => {
    api("/analyses").then(setRuns).catch((err) => setError(err.message));
  }, []);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">История анализов</h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">Каждая загрузка CSV сохраняется как неизменяемая версия.</p>
        </div>
        <OacButton />
      </div>
      {error && <div className="text-red-600">{error}</div>}
      <div className="panel overflow-x-auto">
        <table className="min-w-full text-sm">
          <thead className="bg-paper-100/80 text-left dark:bg-ink-800">
            <tr>
              <th className="px-4 py-3">Хост</th>
              <th className="px-4 py-3">Версия</th>
              <th className="px-4 py-3">Дата</th>
              <th className="px-4 py-3">Score</th>
              <th className="px-4 py-3">Missing</th>
              <th className="px-4 py-3">Critical</th>
              <th className="px-4 py-3">Статус</th>
            </tr>
          </thead>
          <tbody>
            {runs.map((run) => (
              <tr key={run.id} className="border-t border-paper-200 dark:border-ink-700">
                <td className="px-4 py-3">
                  <Link className="text-accent hover:underline" to={`/analyses/${run.id}`}>
                    {run.hostname}
                  </Link>
                </td>
                <td className="px-4 py-3">v{run.version_number}</td>
                <td className="px-4 py-3">{new Date(run.analyzed_at).toLocaleString()}</td>
                <td className="px-4 py-3 font-mono">{scoreLabel(run.compliance_score)}</td>
                <td className="px-4 py-3">{run.missing_count}</td>
                <td className="px-4 py-3 text-red-700">{run.critical_missing}</td>
                <td className="px-4 py-3">
                  <span className={`badge ${statusClass[run.compliance_status] || ""}`}>{run.compliance_status}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
