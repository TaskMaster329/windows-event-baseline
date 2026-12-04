import { FormEvent, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api";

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
  const [profiles, setProfiles] = useState<any[]>([]);
  const [hostname, setHostname] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  const [osVersion, setOsVersion] = useState("");
  const [description, setDescription] = useState("");
  const [files, setFiles] = useState<File[]>([]);
  const [drag, setDrag] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api("/baselines").then((items) => {
      setProfiles(items);
      const preferred = items.find((item: any) => item.code === "member_server") || items[0];
      if (preferred) setSelected([preferred.code]);
    });
  }, []);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError("");
    if (!hostname.trim() || !files.length || !selected.length) {
      setError("Заполните hostname, профиль и хотя бы один CSV.");
      return;
    }
    const body = new FormData();
    body.append("hostname", hostname.trim());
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
          Можно загрузить несколько выгрузок по одному хосту (например, по неделям). Event ID объединяются в один
          анализ. Канал события не угадывается, если его нет в файле.
        </p>
      </div>
      <form className="panel space-y-4 p-5" onSubmit={onSubmit}>
        <label className="block text-sm">
          Hostname *
          <input className="input mt-1" required value={hostname} onChange={(e) => setHostname(e.target.value)} />
        </label>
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
            setDrag(true);
          }}
          onDragLeave={() => setDrag(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDrag(false);
            if (e.dataTransfer.files?.length) {
              setFiles((prev) => mergeFileLists(prev, e.dataTransfer.files));
            }
          }}
        >
          <div className="mb-2 text-sm font-medium">CSV Files *</div>
          <p className="mb-3 text-sm text-slate-500">
            Несколько файлов за разные периоды → один хост, один анализ (объединение Event ID)
          </p>
          <input
            type="file"
            accept=".csv,text/csv"
            multiple
            onChange={(e) => {
              if (e.target.files?.length) {
                setFiles((prev) => mergeFileLists(prev, e.target.files!));
              }
              e.target.value = "";
            }}
          />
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
          {busy ? "Анализ…" : files.length > 1 ? `Объединить ${files.length} файлов и проанализировать` : "Загрузить и проанализировать"}
        </button>
      </form>
    </div>
  );
}
