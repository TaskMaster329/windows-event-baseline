import { useEffect, useState } from "react";
import { api } from "../../api";

type AuditRow = {
  id: string;
  created_at: string;
  action: string;
  entity_type: string;
  entity_id: string;
  details: Record<string, unknown> | null;
};

export default function AuditPage() {
  const [rows, setRows] = useState<AuditRow[]>([]);
  const [error, setError] = useState("");

  useEffect(() => {
    api<AuditRow[]>("/audit")
      .then(setRows)
      .catch((err) => setError(err.message));
  }, []);

  if (error) return <div className="text-red-600">{error}</div>;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="page-title">Журнал аудита</h1>
        <p className="page-subtitle">Последние 100 событий безопасности и администрирования.</p>
      </div>
      <div className="panel overflow-x-auto">
        <table className="data-table">
          <thead>
            <tr>
              <th>Время</th>
              <th>Действие</th>
              <th>Сущность</th>
              <th>ID</th>
              <th>Детали</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.id}>
                <td className="whitespace-nowrap font-mono text-xs">
                  {new Date(row.created_at).toLocaleString()}
                </td>
                <td className="font-medium">{row.action}</td>
                <td>{row.entity_type}</td>
                <td className="max-w-[8rem] truncate font-mono text-xs">{row.entity_id}</td>
                <td className="max-w-md truncate text-xs text-ink-600 dark:text-paper-300">
                  {row.details ? JSON.stringify(row.details) : "—"}
                </td>
              </tr>
            ))}
            {!rows.length && (
              <tr>
                <td colSpan={5} className="text-center text-ink-600">
                  Записей нет
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}