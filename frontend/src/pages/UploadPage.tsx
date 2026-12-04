import { FormEvent, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { api, scoreLabel } from "../api";

function mergeFileLists(current: File[], incoming: FileList | File[]) {
  const next = [...current];
  const seen = new Set(current.map((file) => `${file.name}:${file.size}:${file.lastModified}`));
  for (const file of Array.from(incoming)) {
    if (!file.name.toLowerCase().endsWith(".csv")) continue;
    const key = `${file.name}:${file.size}:${file.lastModified}`;
    if (seen.has(key)) continue;
    seen.add(key);
    next.push(file);
  }
  return next;
}

export default function UploadPage() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const [profiles, setProfiles] = useState<any[]>([]);
  const [hosts, setHosts] = useState<any[]>([]);
  const [mode, setMode] = useState<"existing" | "new">("existing");
  const [hostId, setHostId] = useState("");
  const [hostQuery, setHostQuery] = useState("");
  const [hostname, setHostname] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  const [osVersion, setOsVersion] = useState("");
  const [description, setDescription] = useState("");
  const [files, setFiles] = useState<File[]>([]);
  const [drag, setDrag] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    Promise.all([api("/baselines"), api("/hosts")])
      .then(([baselineItems, hostItems]) => {
        setProfiles(baselineItems);
        setHosts(hostItems);
        const preferred = baselineItems.find((item: any) => item.code === "member_server") || baselineItems[0];
        if (preferred) setSelected([preferred.code]);

        const preset = searchParams.get("host");
        if (preset) {
          const found = hostItems.find((item: any) => item.id === preset);
          if (found) {
            setMode("existing");
            applyHost(found);
            return;
          }
        }
        if (hostItems.length === 0) {
          setMode("new");
        }
      })
      .catch((err) => setError(err.message));
  }, [searchParams]);

  function applyHost(host: any) {
    setHostId(host.id);
    setHostname(host.hostname || "");
    setOsVersion(host.os_version || "");
    setDescription(host.description || "");
    const codes = (host.profiles || []).map((item: any) => item.code);
    if (codes.length) setSelected(codes);
  }

  const filteredHosts = useMemo(() => {
    const needle = hostQuery.trim().toLowerCase();
    if (!needle) return hosts;
    return hosts.filter((host) => {
      const profilesText = (host.profiles || []).map((item: any) => `${item.code} ${item.name}`).join(" ");
      return `${host.hostname} ${profilesText}`.toLowerCase().includes(needle);
    });
  }, [hosts, hostQuery]);

  const selectedHost = hosts.find((item) => item.id === hostId) || null;

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError("");
    const name = mode === "existing" ? selectedHost?.hostname || hostname : hostname;
    if (!name?.trim() || !files.length || !selected.length) {
      setError(mode === "existing" ? "Выберите хост, профиль и хотя бы один CSV." : "Заполните hostname, профиль и хотя бы один CSV.");
      return;
    }
    const body = new FormData();
    body.append("hostname", name.trim());
    body.append("profile_codes", selected.join(","));
    for (const file of files) {
      body.append("files", file);
    }
    if (osVersion) body.append("os_version", osVersion);
    if (description) body.append("description", description);
    setBusy(true);
    try {
      const run = await api("/upload", { method: "POST", body });
      navigate(`/analyses/${run.id}`);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  function removeFile(index: number) {
    setFiles((prev) => prev.filter((_, i) => i !== index));
  }

  const totalBytes = files.reduce((sum, file) => sum + file.size, 0);

  return (
    <div className="mx-auto max-w-3xl space-y-4">
      <div>
        <h1 className="text-2xl font-semibold">Загрузка CSV</h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Можно выбрать уже существующий хост и дописать туда новые выгрузки (по неделям). Event ID объединяются в один
          анализ. Повторная загрузка создаёт новую версию того же хоста.
        </p>
      </div>
      <form className="panel space-y-4 p-5" onSubmit={onSubmit}>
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
            }}
          >
            Новый хост
          </button>
        </div>

        {mode === "existing" ? (
          <div className="space-y-3">
            <label className="block text-sm">
              Поиск хоста
              <input
                className="input mt-1"
                placeholder="Имя или профиль…"
                value={hostQuery}
                onChange={(e) => setHostQuery(e.target.value)}
              />
            </label>
            <label className="block text-sm">
              Хост *
              <select
                className="input mt-1"
                required
                value={hostId}
                onChange={(e) => {
                  const found = hosts.find((item) => item.id === e.target.value);
                  if (found) applyHost(found);
                  else setHostId("");
                }}
              >
                <option value="">Выберите хост…</option>
                {filteredHosts.map((host) => (
                  <option key={host.id} value={host.id}>
                    {host.hostname}
                    {host.profiles?.length ? ` · ${host.profiles.map((item: any) => item.name).join(", ")}` : ""}
                    {host.last_score != null ? ` · ${scoreLabel(host.last_score)}` : ""}
                    {host.version_count ? ` · v${host.version_count}` : ""}
                  </option>
                ))}
              </select>
            </label>
            {selectedHost && (
              <div className="rounded-md border border-paper-200 p-3 text-sm dark:border-ink-700">
                <div className="font-medium">{selectedHost.hostname}</div>
                <div className="text-slate-600 dark:text-slate-400">
                  Профили: {(selectedHost.profiles || []).map((item: any) => item.name).join(", ") || "—"}
                </div>
                <div className="text-slate-600 dark:text-slate-400">
                  Версий анализов: {selectedHost.version_count || 0}
                  {selectedHost.last_analyzed_at
                    ? ` · последняя ${new Date(selectedHost.last_analyzed_at).toLocaleString()}`
                    : ""}
                </div>
              </div>
            )}
            {!hosts.length && <div className="text-sm text-slate-500">Пока нет хостов — создайте нового.</div>}
          </div>
        ) : (
          <label className="block text-sm">
            Hostname *
            <input className="input mt-1" required value={hostname} onChange={(e) => setHostname(e.target.value)} />
          </label>
        )}

        <div>
          <div className="mb-2 text-sm">Windows Host Profile *</div>
          <div className="flex flex-wrap gap-2">
            {profiles.map((profile) => {
              const active = selected.includes(profile.code);
              return (
                <button
                  type="button"
                  key={profile.id}
                  className={`rounded-md px-3 py-2 text-sm ${active ? "bg-accent text-white" : "bg-paper-100 dark:bg-ink-800"}`}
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
        <label className="block text-sm">
          OS Version
          <input className="input mt-1" value={osVersion} onChange={(e) => setOsVersion(e.target.value)} />
        </label>
        <label className="block text-sm">
          Description
          <textarea className="input mt-1" rows={3} value={description} onChange={(e) => setDescription(e.target.value)} />
        </label>
        <div
          className={`rounded-lg border-2 border-dashed p-8 text-center ${drag ? "border-accent bg-accent-soft/40" : "border-paper-200 dark:border-ink-700"}`}
          onDragOver={(e) => {
            e.preventDefault();
            e.stopPropagation();
            setDrag(true);
          }}
          onDragLeave={() => setDrag(false)}
          onDrop={(e) => {
            e.preventDefault();
            e.stopPropagation();
            setDrag(false);
            if (e.dataTransfer.files?.length) {
              setFiles((prev) => mergeFileLists(prev, e.dataTransfer.files));
            }
          }}
        >
          <div className="mb-2 text-sm font-medium">CSV Files *</div>
          <p className="mb-3 text-sm text-slate-500">
            Несколько файлов за разные периоды → один хост, один анализ (объединение Event ID). Поддерживается столбец
            event_source_windows_event_event_id.
          </p>
          <div className="relative inline-block">
            <input
              ref={fileInputRef}
              type="file"
              accept=".csv,text/csv,application/vnd.ms-excel"
              multiple
              className="pointer-events-none absolute inset-0 h-px w-px opacity-0"
              tabIndex={-1}
              onChange={(e) => {
                const list = e.target.files;
                if (list && list.length) {
                  setFiles((prev) => mergeFileLists(prev, list));
                }
                // Allow selecting the same file again later.
                e.target.value = "";
              }}
            />
            <button
              type="button"
              className="btn-primary"
              onClick={(e) => {
                e.preventDefault();
                e.stopPropagation();
                fileInputRef.current?.click();
              }}
            >
              Выбрать файлы…
            </button>
          </div>
          <p className="mt-2 text-xs text-slate-500">Или перетащите CSV в эту область</p>
        </div>
        {!!files.length && (
          <div className="rounded-md border border-paper-200 p-3 text-sm dark:border-ink-700">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <span className="font-medium">
                Файлов: {files.length} · {(totalBytes / 1024).toFixed(1)} КБ
              </span>
              <button type="button" className="btn-ghost" onClick={() => setFiles([])}>
                Очистить список
              </button>
            </div>
            <ul className="space-y-2">
              {files.map((file, index) => (
                <li key={`${file.name}-${file.lastModified}-${index}`} className="flex items-center justify-between gap-3">
                  <span className="font-mono">
                    {index + 1}. {file.name}{" "}
                    <span className="text-slate-500">({(file.size / 1024).toFixed(1)} КБ)</span>
                  </span>
                  <button type="button" className="btn-ghost" onClick={() => removeFile(index)}>
                    Убрать
                  </button>
                </li>
              ))}
            </ul>
          </div>
        )}
        {error && <div className="rounded-md bg-red-50 p-3 text-sm text-red-700 dark:bg-red-950 dark:text-red-200">{error}</div>}
        <button className="btn-primary" disabled={busy} type="submit">
          {busy
            ? "Анализ…"
            : mode === "existing"
              ? files.length > 1
                ? `Дописать ${files.length} файлов к хосту`
                : "Дописать к существующему хосту"
              : files.length > 1
                ? `Объединить ${files.length} файлов и проанализировать`
                : "Загрузить и проанализировать"}
        </button>
      </form>
    </div>
  );
}
