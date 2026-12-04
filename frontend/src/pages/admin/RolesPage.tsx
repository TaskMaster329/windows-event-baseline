import { useEffect, useState } from "react";
import { api } from "../../api";
import { useAuth } from "../../auth";

type RoleRow = { id: string; name: string; permissions: string[]; description: string };

export default function RolesPage() {
  const { role } = useAuth();
  const [roles, setRoles] = useState<RoleRow[]>([]);
  const [allPerms, setAllPerms] = useState<string[]>([]);
  const [error, setError] = useState("");

  useEffect(() => {
    api<{ roles: RoleRow[]; permissions: string[] }>("/rbac/roles")
      .then((data) => {
        setRoles(data.roles || []);
        setAllPerms(data.permissions || []);
      })
      .catch((err) => setError(err.message));
  }, []);

  if (error) return <div className="text-red-600">{error}</div>;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="page-title">Роли и права</h1>
        <p className="page-subtitle">
          Каталог ролей платформы. Ваша роль: <span className="font-mono">{role || "—"}</span>
        </p>
      </div>

      <div className="panel overflow-x-auto">
        <table className="data-table">
          <thead>
            <tr>
              <th>Роль</th>
              <th>Описание</th>
              <th>Права ({allPerms.length} в системе)</th>
            </tr>
          </thead>
          <tbody>
            {roles.map((r) => (
              <tr key={r.id}>
                <td className="font-mono font-medium">{r.name}</td>
                <td className="max-w-xs">{r.description}</td>
                <td>
                  <div className="flex flex-wrap gap-1">
                    {r.permissions.map((p) => (
                      <span key={p} className="badge bg-paper-100 dark:bg-ink-800">
                        {p}
                      </span>
                    ))}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}