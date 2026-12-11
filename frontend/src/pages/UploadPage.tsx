import { FormEvent, useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { api, scoreLabel } from "../api";

const STEPS = ["Хост", "Профили", "Файлы", "Проверка", "Отправка"] as const;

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
  const [step, setStep] = useState(0);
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
  const hostLabel = mode === "existing" ? selectedHost?.hostname || hostname : hostname;
  const totalBytes = files.reduce((sum, file) => sum + file.size, 0);

  function validateStep(s: number): string | null {
    if (s === 0) {
      if (mode === "existing" && !hostId) return "Выберите хост.";
      if (mode === "new" && !hostname.trim()) return "Укажите hostname.";
      return null;
    }
    if (s === 1 && !selected.length) return "Выберите хотя бы один профиль.";
    if (s === 2 && !files.length) return "Добавьте хотя бы один CSV.";
    return null;
  }

  function nextStep() {
    const err = validateStep(step);
    if (err) {
      setError(err);
      return;
    }
    setError("");
    setStep((v) => Math.min(v + 1, STEPS.length - 1));
  }

  function prevStep() {
    setError("");
    setStep((v) => Math.max(v - 1, 0));
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    for (let s = 0; s <= 2; s++) {
      const err = validateStep(s);
      if (err) {
        setError(err);
        setStep(s);
        return;
      }
    }
    const name = hostLabel;
    const body = new FormData();
    body.append("hostname", name.trim());
    body.append("profile_codes", selected.join(","));
    for (const file of files) {
      body.append("files", file);
    }
    if (osVersion) body.append("os_version", osVersion);
    if (description) body.append("description", description);
    setBusy(true);
    setError("");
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

  return (
    <div className="mx-auto max-w-3xl space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="page-title">Загрузка CSV</h1>
          <p className="page-subtitle">
            Пошаговый мастер: хост → профили → файлы → проверка → анализ. Несколько CSV объединяются в один анализ.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Link className="btn-ghost" to={hostId ? `/siem?host=${hostId}` : "/siem"}>
            Из SIEM
          </Link>
          <Link className="btn-ghost" to={hostId ? `/clickhouse?host=${hostId}` : "/clickhouse"}>
            Из ClickHouse
          </Link>
        </div>
      </div>

      <div className="wizard-steps">
        {STEPS.map((label, i) => (
          <div
            key={label}
            className={`wizard-step ${i === step ? "wizard-step-active" : i < step ? "wizard-step-done" : ""}`}
          >
            <span className="font-mono text-xs">{i + 1}</span>
            {label}
          </div>
        ))}
      </div>

      <form className="panel space-y-4 p-5" onSubmit={onSubmit}>
        {step === 0 && (
          <>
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
                  <input className="input mt-1" placeholder="Имя или профиль…" value={hostQuery} onChange={(e) => setHostQuery(e.target.value)} />
                </label>
                <label className="block text-sm">
                  Хост *
                  <select
                    className="input mt-1"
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
                      </option>
                    ))}
                  </select>
                </label>
                {selectedHost && (
                  <div className="rounded-md border border-paper-200 p-3 text-sm dark:border-ink-700">
                    <div className="font-medium">{selectedHost.hostname}</div>
                    <div className="text-ink-600 dark:text-paper-300">
                      Версий: {selectedHost.version_count || 0}
                      {selectedHost.last_analyzed_at ? ` · ${new Date(selectedHost.last_analyzed_at).toLocaleString()}` : ""}
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <>
                <label className="block text-sm">
                  Hostname *
                  <input className="input mt-1" value={hostname} onChange={(e) => setHostname(e.target.value)} />
                </label>
                <label className="block text-sm">
                  OS Version
                  <input className="input mt-1" value={osVersion} onChange={(e) => setOsVersion(e.target.value)} />
                </label>
                <label className="block text-sm">
                  Description
                  <textarea className="input mt-1" rows={2} value={description} onChange={(e) => setDescription(e.target.value)} />
                </label>
              </>
            )}
          </>
        )}

        {step === 1 && (
          <div>
            <div className="mb-2 text-sm font-medium">Windows Host Profile *</div>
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
            {mode === "existing" && (
              <div className="mt-4 grid gap-3 sm:grid-cols-2">
                <label className="block text-sm">
                  OS Version
                  <input className="input mt-1" value={osVersion} onChange={(e) => setOsVersion(e.target.value)} />
                </label>
                <label className="block text-sm sm:col-span-2">
                  Description
                  <textarea className="input mt-1" rows={2} value={description} onChange={(e) => setDescription(e.target.value)} />
                </label>
              </div>
            )}
          </div>
        )}

        {step === 2 && (
          <>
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
              <p className="mb-3 text-sm text-ink-600">Перетащите файлы или выберите с диска.</p>
              <input
                ref={fileInputRef}
                type="file"
                accept=".csv,text/csv,application/vnd.ms-excel"
                multiple
                className="pointer-events-none absolute inset-0 h-px w-px opacity-0"
                tabIndex={-1}
                onChange={(e) => {
                  const list = e.target.files;
                  if (list && list.length) setFiles((prev) => mergeFileLists(prev, list));
                  e.target.value = "";
                }}
              />
              <button
                type="button"
                className="btn-primary"
                onClick={() => fileInputRef.current?.click()}
              >
                Выбрать файлы…
              </button>
            </div>
            {!!files.length && (
              <div className="rounded-md border border-paper-200 p-3 text-sm dark:border-ink-700">
                <div className="mb-2 flex justify-between">
                  <span className="font-medium">
                    Файлов: {files.length} · {(totalBytes / 1024).toFixed(1)} КБ
                  </span>
                  <button type="button" className="btn-ghost" onClick={() => setFiles([])}>
                    Очистить
                  </button>
                </div>
                <ul className="space-y-2">
                  {files.map((file, index) => (
                    <li key={`${file.name}-${index}`} className="flex justify-between gap-3">
                      <span className="font-mono">
                        {file.name} ({(file.size / 1024).toFixed(1)} КБ)
                      </span>
                      <button type="button" className="btn-ghost py-1" onClick={() => removeFile(index)}>
                        Убрать
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </>
        )}

        {step === 3 && (
          <dl className="space-y-2 text-sm">
            <div className="flex gap-2 border-b border-paper-100 py-2 dark:border-ink-800">
              <dt className="w-32 text-ink-600">Хост</dt>
              <dd className="font-medium">{hostLabel}</dd>
            </div>
            <div className="flex gap-2 border-b border-paper-100 py-2 dark:border-ink-800">
              <dt className="w-32 text-ink-600">Профили</dt>
              <dd>{selected.join(", ")}</dd>
            </div>
            <div className="flex gap-2 border-b border-paper-100 py-2 dark:border-ink-800">
              <dt className="w-32 text-ink-600">Файлы</dt>
              <dd>
                {files.length} шт. · {(totalBytes / 1024).toFixed(1)} КБ
              </dd>
            </div>
            {osVersion && (
              <div className="flex gap-2 py-2">
                <dt className="w-32 text-ink-600">OS</dt>
                <dd>{osVersion}</dd>
              </div>
            )}
          </dl>
        )}

        {step === 4 && (
          <p className="text-sm text-ink-600">
            Готово к анализу хоста <strong>{hostLabel}</strong> с {files.length} файл(ами). Нажмите «Запустить анализ».
          </p>
        )}

        {error && <div className="rounded-md bg-red-50 p-3 text-sm text-red-700 dark:bg-red-950 dark:text-red-200">{error}</div>}

        <div className="flex flex-wrap justify-between gap-2 border-t border-paper-200 pt-4 dark:border-ink-700">
          <button type="button" className="btn-ghost" disabled={step === 0} onClick={prevStep}>
            Назад
          </button>
          {step < STEPS.length - 1 ? (
            <button type="button" className="btn-primary" onClick={nextStep}>
              Далее
            </button>
          ) : (
            <button className="btn-primary" disabled={busy} type="submit">
              {busy ? "Анализ…" : "Запустить анализ"}
            </button>
          )}
        </div>
      </form>
    </div>
  );
}