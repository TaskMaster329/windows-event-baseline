import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api, scoreLabel } from "../api";
import OacButton from "../components/OacButton";

type MatrixColumn = { key: string; event_id: number; channel: string };
type MatrixHost = {
  host_id: string;
  hostname: string;
  run_id: string | null;
  compliance_score: number | null;
  cells: Record<string, boolean>;
};

export default function MatrixPage() {
  const [data, setData] = useState<{
    event_ids: number[];
    columns?: MatrixColumn[];
    hosts: MatrixHost[];
    organization?: any;
  } | null>(null);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState("");

  useEffect(() => {
    api("/matrix")
      .then(setData)
      .catch((err) => setError(err.message));
  }, []);

  const filteredHosts = useMemo(() => {
    if (!data) return [];
    const needle = filter.trim().toLowerCase();
    if (!needle) return data.hosts;
    return data.hosts.filter((host) => host.hostname.toLowerCase().includes(needle));
  }, [data, filter]);

  if (error) {
    return <div className="rounded-md bg-red-50 p-3 text-sm text-red-700 dark:bg-red-950 dark:text-red-200">{error}</div>;
  }
  if (!data) {
    return <div className="text-sm text-slate-500">Загрузка сводной матрицы…</div>;
  }

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-2xl font-semibold">Сводный режим</h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Организация: {data.organization?.name || "—"}. Слева — Linux-хосты, сверху — уникальные идентификаторы событий
          из последних загрузок.
        </p>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <input
          className="input max-w-sm"
          placeholder="Фильтр хостов…"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        />
        <div className="text-sm text-slate-500">
          Хостов: {filteredHosts.length} · События: {(data.columns || data.event_ids).length}
        </div>
        <OacButton className="btn-primary" />
      </div>
      {!(data.columns || data.event_ids).length ? (
        <div className="panel p-5 text-sm text-slate-600 dark:text-slate-400">
          Пока нет загруженных событий. <Link className="text-accent underline" to="/clickhouse">Загрузите из ClickHouse</Link>.
        </div>
      ) : (
        <div className="panel overflow-auto">
          <table className="min-w-full border-collapse text-sm">
            <thead>
              <tr>
                <th className="sticky left-0 z-20 border-b border-r border-paper-200 bg-paper-50 px-3 py-2 text-left dark:border-ink-700 dark:bg-ink-900">
                  Хост
                </th>
                {(data.columns || data.event_ids.map((eventId) => ({ key: String(eventId), event_id: eventId, channel: "" }))).map((column) => (
                  <th
                    key={column.key}
                    className="border-b border-paper-200 px-2 py-2 text-center font-mono text-xs dark:border-ink-700"
                    title={column.channel ? `${column.event_id} ${column.channel}` : `Событие ${column.event_id}`}
                  >
                    <div>{column.event_id}</div>
                    {column.channel ? <div className="max-w-[7rem] truncate font-sans font-normal">{column.channel}</div> : null}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {filteredHosts.map((host) => (
                <tr key={host.host_id} className="odd:bg-white/40 dark:odd:bg-ink-950/40">
                  <td className="sticky left-0 z-10 border-r border-paper-200 bg-paper-50 px-3 py-2 dark:border-ink-700 dark:bg-ink-900">
                    <Link className="font-medium hover:underline" to={`/hosts/${host.host_id}`}>
                      {host.hostname}
                    </Link>
                    <div className="text-xs text-slate-500">{scoreLabel(host.compliance_score)}</div>
                  </td>
                  {(data.columns || data.event_ids.map((eventId) => ({ key: String(eventId), event_id: eventId, channel: "" }))).map((column) => {
                    const present = host.cells[column.key];
                    return (
                      <td
                        key={`${host.host_id}-${column.key}`}
                        className={`border-b border-paper-100 px-2 py-2 text-center dark:border-ink-800 ${
                          present
                            ? "bg-emerald-100/80 text-emerald-900 dark:bg-emerald-950/60 dark:text-emerald-100"
                            : "text-slate-300 dark:text-slate-700"
                        }`}
                      >
                        {present ? "●" : "·"}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
