import { FormEvent, useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { api } from "../api";

export default function ClickHouseImportPage() {
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const [hosts, setHosts] = useState<any[]>([]);
  const [profiles, setProfiles] = useState<any[]>([]);
  const [source, setSource] = useState<any>(null);
  const [mode, setMode] = useState<"existing" | "new">("existing");
  const [hostId, setHostId] = useState(params.get("host") || "");
  const [hostname, setHostname] = useState("");
  const [selectedProfiles, setSelectedProfiles] = useState<string[]>([]);
  const [osVersion, setOsVersion] = useState("");
  const [description, setDescription] = useState("");
  const [hostIp, setHostIp] = useState("");
  const [days, setDays] = useState(7);
  const [preview, setPreview] = useState<any>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [job, setJob] = useState<"preview" | "analyze" | null>(null);
  const [elapsed, setElapsed] = useState(0);

  useEffect(() => {
    Promise.all([api("/hosts"), api("/baselines"), api("/settings/clickhouse")])
      .then(([hostItems, baselineItems, cfg]) => {
        setHosts(hostItems);
        setProfiles(baselineItems);
        setSource(cfg);
        setDays(cfg.default_days || 7);
        const preferred = baselineItems.find((item: any) => item.code === "member_server") || baselineItems[0];
        if (preferred) setSelectedProfiles([preferred.code]);

        const preset = params.get("host");
        if (preset) {
          const found = hostItems.find((h: any) => h.id === preset);
          if (found) {
            setMode("existing");
            applyExisting(found);
            return;
          }
        }
        if (!hostItems.length) {
          setMode("new");
        } else if (!preset) {
          applyExisting(hostItems[0]);
        }
      })
      .catch((err) => setError(err.message));
  }, [params]);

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

  function applyExisting(host: any) {
    setHostId(host.id);
    setHostname(host.hostname || "");
    setHostIp(host.siem_host_ip || "");
    setOsVersion(host.os_version || "");
    setDescription(host.description || "");
    const codes = (host.profiles || []).map((p: any) => p.code);
    if (codes.length) setSelectedProfiles(codes);
  }

  const selected = hosts.find((h) => h.id === hostId);

  function onHostChange(id: string) {
    setHostId(id);
    const found = hosts.find((h) => h.id === id);
    if (found) applyExisting(found);
    setPreview(null);
  }

  function analyzeBody() {
    const body: Record<string, unknown> = {
      host_ip: hostIp.trim(),
      days: Number(days),
      save_host_ip: true,
      profile_codes: selectedProfiles,
      os_version: osVersion || null,
      description: description || null,
    };
    if (mode === "existing") {
      body.host_id = hostId;
    } else {
      body.hostname = hostname.trim();
    }
    return body;
  }

  async function runPreview() {
    if (!hostIp.trim()) {
      setError("Укажите HOST_IP.");
      return;
    }
    setBusy(true);
    setJob("preview");
    setError("");
    setPreview(null);
    try {
      const result = await api("/clickhouse/preview", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          host_id: mode === "existing" ? hostId || null : null,
          hostname: mode === "new" ? hostname.trim() || null : null,
          host_ip: hostIp.trim(),
          days: Number(days),
        }),
      });
      setPreview(result);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
      setJob(null);
    }
  }

  async function onAnalyze(e: FormEvent) {
    e.preventDefault();
    if (mode === "existing" && !hostId) {
      setError("Выберите хост.");
      return;
    }
    if (mode === "new" && !hostname.trim()) {
      setError("Укажите hostname нового хоста.");
      return;
    }
    if (!hostIp.trim()) {
      setError("Укажите HOST_IP.");
      return;
    }
    if (!selectedProfiles.length) {
      setError("Выберите хотя бы один Baseline-профиль.");
      return;
    }
    setBusy(true);
    setJob("analyze");
    setError("");
    try {
      const run = await api("/clickhouse/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(analyzeBody()),
      });
      navigate(`/analyses/${run.id}`);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
      setJob(null);
    }
  }

  const queryDetail = source?.tenant_id
    ? job === "analyze"
      ? "Сначала SET SL_tenant_id, затем SELECT, затем расчёт baseline."
      : "Сначала SET SL_tenant_id, затем SELECT по IP и окну в днях."
    : job === "analyze"
      ? "SELECT по IP и окну в днях, затем расчёт baseline."
      : "SELECT по IP и окну в днях.";

  const events = preview?.events || [];

  return (
    <div className={`mx-auto max-w-3xl space-y-4 ${busy ? "pb-20" : ""}`}>
      <div>
        <h1 className="page-title">Загрузка из ClickHouse</h1>
        <p className="page-subtitle">
          Считает Windows Event ID в <span className="font-mono">siem.events</span> за окно в днях и создаёт новую версию
          анализа. Текст запроса фиксированный, подставляются только IP и число дней.
        </p>
      </div>

      {!source?.configured && (
        <div className="rounded-md bg-amber-50 p-3 text-sm text-amber-900 dark:bg-amber-950 dark:text-amber-100">
          ClickHouse ещё не настроен. Укажите URL и пользователя в{" "}
          <Link className="underline" to="/admin/settings">
            Системных настройках
          </Link>
          .
        </div>
      )}

      <form className="panel space-y-4 p-5" onSubmit={onAnalyze}>
        <div className="rounded-md border border-paper-200 p-3 text-sm dark:border-ink-700">
          <div className="font-medium">Поля, которые вводите сами</div>
          <ul className="mt-2 list-disc space-y-1 pl-5 text-ink-600 dark:text-paper-300">
            <li>
              <strong>HOST_IP</strong> — <span className="font-mono">eventsource_ipv4</span>, свой для каждого хоста
            </li>
            <li>
              <strong>Дни</strong> — <span className="font-mono">now() - toIntervalDay(N)</span>
            </li>
            <li>URL, пользователь и пароль — в системных настройках</li>
          </ul>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            className={`rounded-md px-3 py-2 text-sm ${mode === "existing" ? "bg-accent text-white" : "bg-paper-100 dark:bg-ink-800"}`}
            onClick={() => setMode("existing")}
            disabled={!hosts.length}
          >
            Существующий хост
          </button>
          <button
            type="button"
            className={`rounded-md px-3 py-2 text-sm ${mode === "new" ? "bg-accent text-white" : "bg-paper-100 dark:bg-ink-800"}`}
            onClick={() => {
              setMode("new");
              setHostId("");
              setHostname("");
              setHostIp("");
              setOsVersion("");
              setDescription("");
              setPreview(null);
            }}
          >
            Новый хост
          </button>
        </div>

        {mode === "existing" ? (
          <label className="block text-sm">
            Хост *
            <select className="input mt-1" value={hostId} onChange={(e) => onHostChange(e.target.value)} required>
              <option value="">Выберите…</option>
              {hosts.map((host) => (
                <option key={host.id} value={host.id}>
                  {host.hostname}
                  {host.siem_host_ip ? ` · ${host.siem_host_ip}` : ""}
                </option>
              ))}
            </select>
          </label>
        ) : (
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="block text-sm sm:col-span-2">
              Hostname *
              <input
                className="input mt-1"
                placeholder="dc01.example.local"
                value={hostname}
                onChange={(e) => setHostname(e.target.value)}
                required
              />
            </label>
            <label className="block text-sm">
              OS Version
              <input className="input mt-1" value={osVersion} onChange={(e) => setOsVersion(e.target.value)} />
            </label>
            <label className="block text-sm sm:col-span-2">
              Описание
              <textarea className="input mt-1" rows={2} value={description} onChange={(e) => setDescription(e.target.value)} />
            </label>
          </div>
        )}

        <div>
          <div className="mb-2 text-sm font-medium">Baseline-профили *</div>
          <div className="flex flex-wrap gap-2">
            {profiles.map((profile) => {
              const active = selectedProfiles.includes(profile.code);
              return (
                <button
                  type="button"
                  key={profile.id}
                  className={`rounded-md px-3 py-2 text-sm ${active ? "bg-accent text-white" : "bg-paper-100 dark:bg-ink-800"}`}
                  onClick={() =>
                    setSelectedProfiles((prev) =>
                      active ? prev.filter((code) => code !== profile.code) : [...prev, profile.code]
                    )
                  }
                >
                  {profile.name}
                </button>
              );
            })}
          </div>
          {mode === "existing" && selected && !selected.profiles?.length && (
            <div className="mt-2 text-xs text-amber-700">У хоста пока нет профилей — отметьте их выше перед анализом.</div>
          )}
        </div>

        <label className="block text-sm">
          HOST_IP *
          <input
            className="input mt-1 font-mono"
            placeholder="10.11.20.1"
            value={hostIp}
            onChange={(e) => setHostIp(e.target.value)}
            required
          />
        </label>

        <label className="block text-sm">
          Дни *
          <input
            className="input mt-1 max-w-[12rem]"
            type="number"
            min={1}
            max={3650}
            value={days}
            onChange={(e) => setDays(Number(e.target.value))}
            required
          />
          <div className="mt-1 font-mono text-xs text-ink-600">→ toIntervalDay({Number(days) || 7})</div>
        </label>

        {error && <div className="text-sm text-red-600">{error}</div>}

        <div className="flex flex-wrap gap-2">
          <button type="button" className="btn-ghost" disabled={busy || !source?.configured} onClick={runPreview}>
            {job === "preview" ? "Запрос…" : "Предпросмотр"}
          </button>
          <button className="btn-primary" type="submit" disabled={busy || !source?.configured}>
            {job === "analyze" ? "Запрос…" : "Загрузить и проанализировать"}
          </button>
          <Link className="btn-ghost" to="/siem">
            Из SIEM
          </Link>
        </div>

        {preview && (
          <div className="rounded-md bg-paper-100 p-3 text-sm dark:bg-ink-800">
            <div>
              Event ID: <span className="font-mono font-medium">{preview.count}</span> · {preview.days} дн. ·{" "}
              {preview.host_ip}
              {events.some((row: { normalized?: boolean }) => row.normalized === false)
                ? " · есть ненормализованные"
                : ""}
            </div>
            {events.length ? (
              <div className="mt-2 max-h-64 overflow-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="text-ink-600 dark:text-paper-300">
                      <th className="py-1 pr-3 font-medium">Event ID</th>
                      <th className="py-1 pr-3 font-medium">Канал</th>
                      <th className="py-1 pr-3 font-medium">Всего</th>
                      <th className="py-1 pr-3 font-medium">Нормализовано</th>
                      <th className="py-1 font-medium">Ненормализовано</th>
                    </tr>
                  </thead>
                  <tbody className="font-mono">
                    {events.map((row: { event_id: number; channel?: string; total: number; parsed?: number; not_parsed?: number; normalized?: boolean }) => (
                      <tr key={`${row.event_id}-${row.channel || ""}`} className={row.normalized === false ? "text-amber-800 dark:text-amber-200" : ""}>
                        <td className="py-0.5 pr-3">{row.event_id}</td>
                        <td className="py-0.5 pr-3">{row.channel || "—"}</td>
                        <td className="py-0.5 pr-3">{Number(row.total).toLocaleString("ru-RU")}</td>
                        <td className="py-0.5 pr-3">{Number(row.parsed || 0).toLocaleString("ru-RU")}</td>
                        <td className="py-0.5">{Number(row.not_parsed || 0).toLocaleString("ru-RU")}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                <div className="mt-2 text-ink-600 dark:text-paper-300">
                  <span className="font-mono">parsinginfo_isparsed = false</span> — событие ненормализовано.
                </div>
              </div>
            ) : (
              <div className="mt-2 text-ink-600 dark:text-paper-300">За это окно событий нет.</div>
            )}
            {preview.preamble ? (
              <pre className="mt-2 overflow-auto text-xs text-ink-600 dark:text-paper-300">{preview.preamble}</pre>
            ) : null}
            <pre className="mt-2 overflow-auto text-xs text-ink-600 dark:text-paper-300">{preview.query}</pre>
          </div>
        )}
      </form>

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
              <div className="text-sm font-medium">Запрос выполняется в ClickHouse</div>
              <div className="text-xs text-ink-600 dark:text-paper-300">{queryDetail}</div>
            </div>
            <div className="font-mono text-sm tabular-nums text-ink-600 dark:text-paper-300">{elapsed} с</div>
          </div>
        </div>
      )}
    </div>
  );
}
