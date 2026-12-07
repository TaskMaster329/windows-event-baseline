import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, downloadUrl, scoreLabel } from "../api";
import OacButton from "../components/OacButton";

export default function ReportsPage() {
  const [runs, setRuns] = useState<any[]>([]);
  const [selected, setSelected] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    api("/analyses")
      .then((items) => {
        setRuns(items);
        if (items[0]) setSelected(items[0].id);
      })
      .catch((err) => setError(err.message));
  }, []);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Отчёты</h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">Экспорт HTML, PDF, CSV, JSON и XLSX по выбранной версии анализа.</p>
        </div>
        <OacButton to={selected ? `/oac?run=${selected}` : "/oac"} />
      </div>
      {error && <div className="text-red-600">{error}</div>}
      <div className="panel space-y-4 p-4">
        <label className="block text-sm">
          Версия анализа
          <select className="input mt-1" value={selected} onChange={(e) => setSelected(e.target.value)}>
            {runs.map((run) => (
              <option key={run.id} value={run.id}>
                {run.hostname} · v{run.version_number} · {scoreLabel(run.compliance_score)}
              </option>
            ))}
          </select>
        </label>
        <div className="flex flex-wrap gap-2">
          {["html", "pdf", "csv", "json", "xlsx"].map((fmt) => (
            <button key={fmt} className="btn-primary" disabled={!selected} onClick={() => downloadUrl(`/analyses/${selected}/export/${fmt}`)}>
              Экспорт {fmt.toUpperCase()}
            </button>
          ))}
        </div>
        {selected && (
          <Link className="text-sm text-accent hover:underline" to={`/analyses/${selected}`}>
            Открыть анализ
          </Link>
        )}
      </div>
    </div>
  );
}
