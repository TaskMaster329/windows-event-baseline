import { FormEvent, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api";

export default function UploadPage() {
  const navigate = useNavigate();
  const [profiles, setProfiles] = useState<any[]>([]);
  const [hostname, setHostname] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  const [osVersion, setOsVersion] = useState("");
  const [description, setDescription] = useState("");
  const [file, setFile] = useState<File | null>(null);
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
    if (!hostname.trim() || !file || !selected.length) {
      setError("Заполните hostname, профиль и CSV.");
      return;
    }
    const body = new FormData();
    body.append("hostname", hostname.trim());
    body.append("profile_codes", selected.join(","));
    body.append("file", file);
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

  return (
    <div className="mx-auto max-w-3xl space-y-4">
      <div>
        <h1 className="text-2xl font-semibold">Загрузка CSV</h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          После загрузки запускается Baseline Analysis. Канал события не угадывается, если его нет в файле.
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
            const next = e.dataTransfer.files?.[0];
            if (next) setFile(next);
          }}
        >
          <div className="mb-2 text-sm font-medium">CSV File *</div>
          <p className="mb-3 text-sm text-slate-500">Перетащите файл сюда или выберите вручную</p>
          <input
            type="file"
            accept=".csv,text/csv"
            onChange={(e) => setFile(e.target.files?.[0] || null)}
          />
          {file && <div className="mt-3 font-mono text-sm">{file.name}</div>}
        </div>
        {error && <div className="rounded-md bg-red-50 p-3 text-sm text-red-700 dark:bg-red-950 dark:text-red-200">{error}</div>}
        <button className="btn-primary" disabled={busy} type="submit">
          {busy ? "Анализ…" : "Загрузить и проанализировать"}
        </button>
      </form>
    </div>
  );
}
