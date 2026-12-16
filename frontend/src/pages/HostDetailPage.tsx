import { FormEvent, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, scoreLabel, severityClass, statusClass } from "../api";
import OacButton from "../components/OacButton";

const TABS = [
  { id: "overview", label: "Обзор" },
  { id: "issues", label: "Проблемы" },
  { id: "history", label: "История" },
  { id: "settings", label: "Настройки" },
] as const;

type TabId = (typeof TABS)[number]["id"];

export default function HostDetailPage() {
  const { id } = useParams();
  const [host, setHost] = useState<any>(null);
  const [profiles, setProfiles] = useState<any[]>([]);
  const [selected, setSelected] = useState<string[]>([]);
  const [osVersion, setOsVersion] = useState("");
  const [description, setDescription] = useState("");
  const [siemHostIp, setSiemHostIp] = useState("");
  const [oacRole, setOacRole] = useState("");
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [tab, setTab] = useState<TabId>("overview");

  const load = () =>
    api(`/hosts/${id}`)
      .then((data) => {
        setHost(data);
        setSelected(data.profiles.map((p: any) => p.code));
        setOsVersion(data.os_version || "");
        setDescription(data.description || "");
        setSiemHostIp(data.siem_host_ip || "");
        setOacRole(data.oac_role || "");
      })
      .catch((err) => setError(err.message));

  useEffect(() => {
    load();
    api("/baselines").then(setProfiles).catch(() => undefined);
  }, [id]);

  async function save(e: FormEvent) {
    e.preventDefault();
    setMessage("");
    setError("");
    try {
      await api(`/hosts/${id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          os_version: osVersion,
          description,
          siem_host_ip: siemHostIp,
          oac_role: oacRole || null,
          profile_codes: selected,
        }),
      });
      setMessage("Сохранено. Новый анализ будет использовать обновлённые профили.");
      load();
    } catch (err: any) {
      setError(err.message);
    }
  }

  if (!host && !error) return <div>Загрузка…</div>;
  if (!host) return <div className="text-red-600">{error}</div>;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="page-title">{host.hostname}</h1>
          <p className="page-subtitle">
            Score {scoreLabel(host.last_score)} · Critical {host.last_critical_missing} · High {host.last_high_missing}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <OacButton to={`/oac?host=${host.id}`} />
          <Link className="btn-ghost" to={`/siem?host=${host.id}`}>
            Из SIEM
          </Link>
          <Link className="btn-ghost" to={`/clickhouse?host=${host.id}`}>
            Из ClickHouse
          </Link>
          <Link className="btn-primary" to={`/upload?host=${host.id}`}>
            Загрузить CSV
          </Link>
        </div>
      </div>

      <div className="tabs">
        {TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            className={`tab ${tab === t.id ? "tab-active" : ""}`}
            onClick={() => setTab(t.id)}
          >
            {t.label}
          </button>
        ))}
      </div>

      {tab === "overview" && (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {[
            ["Score", scoreLabel(host.last_score)],
            ["Версий анализов", host.version_count ?? (host.runs?.length || 0)],
            ["Critical", host.last_critical_missing],
            ["High", host.last_high_missing],
          ].map(([label, value]) => (
            <div key={String(label)} className="stat-card">
              <div className="stat-card-label">{label}</div>
              <div className="stat-card-value">{value}</div>
            </div>
          ))}
          <div className="panel p-4 sm:col-span-2 lg:col-span-4">
            <div className="text-sm text-ink-600 dark:text-paper-300">
              <DetailRow label="OS" value={host.os_version || "—"} />
              <DetailRow label="SIEM HOST_IP" value={host.siem_host_ip || "—"} />
              <DetailRow label="Профили" value={host.profiles.map((p: any) => p.name).join(", ") || "—"} />
              <DetailRow label="Роль ОАЦ" value={oacRoleLabel(host.oac_role_effective, !host.oac_role)} />
              <DetailRow
                label="Последний анализ"
                value={host.last_analyzed_at ? new Date(host.last_analyzed_at).toLocaleString() : "—"}
              />
              <DetailRow label="Статус" value={host.compliance_status} />
              {host.description && <p className="mt-2">{host.description}</p>}
            </div>
          </div>
        </div>
      )}

      {tab === "issues" && (
        <div className="panel p-4">
          <div className="space-y-2">
            {(host.current_issues || []).map((item: any, index: number) => (
              <div key={`${item.event_id}-${index}`} className="flex flex-wrap gap-2 border-b border-paper-100 py-2 text-sm dark:border-ink-800">
                <span className="font-mono">{item.event_id}</span>
                <span className="text-ink-600 dark:text-paper-300">{item.channel || "—"}</span>
                <span>{item.name}</span>
                <span className={`badge ${severityClass[item.severity] || ""}`}>{item.severity}</span>
              </div>
            ))}
            {!host.current_issues?.length && (
              <div className="text-sm text-ink-600">Нет обязательных Missing в последней версии.</div>
            )}
          </div>
        </div>
      )}

      {tab === "history" && (
        <div className="panel overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>Версия</th>
                <th>Дата</th>
                <th>Score</th>
                <th>Critical</th>
                <th>Δ</th>
                <th>Статус</th>
              </tr>
            </thead>
            <tbody>
              {(host.runs || []).map((run: any) => (
                <tr key={run.id}>
                  <td>
                    <Link className="text-accent hover:underline" to={`/analyses/${run.id}`}>
                      v{run.version_number}
                    </Link>
                  </td>
                  <td>{new Date(run.analyzed_at).toLocaleString()}</td>
                  <td className="font-mono">{scoreLabel(run.compliance_score)}</td>
                  <td>{run.critical_missing}</td>
                  <td>{run.score_delta ?? "—"}</td>
                  <td>
                    <span className={`badge ${statusClass[run.compliance_status] || ""}`}>{run.compliance_status}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === "settings" && (
        <form className="panel grid gap-3 p-4 md:grid-cols-2" onSubmit={save}>
          <label className="text-sm">
            OS Version
            <input className="input mt-1" value={osVersion} onChange={(e) => setOsVersion(e.target.value)} />
          </label>
          <label className="text-sm">
            SIEM HOST_IP <span className="text-ink-600">(eventsource_ipv4)</span>
            <input
              className="input mt-1 font-mono"
              placeholder="10.0.0.15"
              value={siemHostIp}
              onChange={(e) => setSiemHostIp(e.target.value)}
            />
          </label>
          <label className="text-sm md:col-span-2">
            Роль для сетки ОАЦ
            <select className="input mt-1 max-w-xs" value={oacRole} onChange={(e) => setOacRole(e.target.value)}>
              <option value="">По профилю</option>
              <option value="domain_controller">Контроллер домена</option>
              <option value="domain_member">ПК в домене</option>
              <option value="standalone">ПК не в домене</option>
            </select>
          </label>
          <label className="text-sm md:col-span-2">
            Описание
            <textarea className="input mt-1" rows={2} value={description} onChange={(e) => setDescription(e.target.value)} />
          </label>
          <div className="md:col-span-2">
            <div className="mb-2 text-sm">Baseline-профили</div>
            <div className="flex flex-wrap gap-2">
              {profiles.map((profile) => {
                const active = selected.includes(profile.code);
                return (
                  <button
                    type="button"
                    key={profile.id}
                    className={`badge ${active ? "bg-accent text-white" : "bg-paper-100 dark:bg-ink-800"}`}
                    onClick={() =>
                      setSelected((prev) => (active ? prev.filter((code) => code !== profile.code) : [...prev, profile.code]))
                    }
                  >
                    {profile.name}
                  </button>
                );
              })}
            </div>
          </div>
          <div className="md:col-span-2">
            <button className="btn-primary" type="submit">
              Сохранить профиль хоста
            </button>
            {message && <span className="ml-3 text-sm text-emerald-700">{message}</span>}
            {error && <span className="ml-3 text-sm text-red-600">{error}</span>}
          </div>
        </form>
      )}
    </div>
  );
}

function oacRoleLabel(role: string | null | undefined, inferred = false) {
  const name =
    role === "domain_controller" ? "Контроллер домена" : role === "domain_member" ? "ПК в домене" : "ПК не в домене";
  return inferred ? `${name} (по профилю)` : name;
}

function DetailRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex gap-2 py-0.5">
      <span className="w-36 shrink-0 text-ink-600">{label}:</span>
      <span>{value}</span>
    </div>
  );
}