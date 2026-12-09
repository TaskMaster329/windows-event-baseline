import { FormEvent, useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { api } from "../api";

export default function SiemImportPage() {
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const [hosts, setHosts] = useState<any[]>([]);
  const [siem, setSiem] = useState<any>(null);
  const [hostId, setHostId] = useState(params.get("host") || "");
  const [hostIp, setHostIp] = useState("");
  const [days, setDays] = useState(1);
  const [preview, setPreview] = useState<any>(null);
  const [debug, setDebug] = useState<any>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    Promise.all([api("/hosts"), api("/settings/siem")])
      .then(([hostItems, siemCfg]) => {
        setHosts(hostItems);
        setSiem(siemCfg);
        setDays(siemCfg.default_days || 1);
        const preset = params.get("host");
        const found = hostItems.find((h: any) => h.id === preset) || hostItems[0];
        if (found) {
          setHostId(found.id);
          setHostIp(found.siem_host_ip || "");
        }
      })
      .catch((err) => setError(err.message));
  }, [params]);

  const selected = hosts.find((h) => h.id === hostId);

  function onHostChange(id: string) {
    setHostId(id);
    const found = hosts.find((h) => h.id === id);
    setHostIp(found?.siem_host_ip || "");
    setPreview(null);
  }

  async function loadDebug() {
    try {
      setDebug(await api("/siem/debug"));
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function runPreview() {
    setBusy(true);
    setError("");
    setPreview(null);
    try {
      const result = await api("/siem/preview", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ host_id: hostId || null, host_ip: hostIp.trim(), days: Number(days) }),
      });
      setPreview(result);
      setDebug({ last_request: result.debug || null, note: "preview ok" });
    } catch (err: any) {
      setError(err.message);
      await loadDebug();
    } finally {
      setBusy(false);
    }
  }

  async function onAnalyze(e: FormEvent) {
    e.preventDefault();
    if (!hostId) {
      setError("Выберите хост.");
      return;
    }
    if (!hostIp.trim()) {
      setError("Укажите HOST_IP.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const run = await api("/siem/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          host_id: hostId,
          host_ip: hostIp.trim(),
          days: Number(days),
          save_host_ip: true,
        }),
      });
      navigate(`/analyses/${run.id}`);
    } catch (err: any) {
      setError(err.message);
      await loadDebug();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mx-auto max-w-3xl space-y-4">
      <div>
        <h1 className="page-title">Загрузка из SIEM</h1>
        <p className="page-subtitle">
          Подтягивает уникальные Windows Event ID из SIEM и создаёт новую версию анализа (как CSV, но без файла).
        </p>
      </div>

      {!siem?.configured && (
        <div className="rounded-md bg-amber-50 p-3 text-sm text-amber-900 dark:bg-amber-950 dark:text-amber-100">
          SIEM ещё не настроен. Укажите URL и Bearer token в{" "}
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
              <strong>HOST_IP</strong> — IP хоста в SIEM (<span className="font-mono">eventsource_ipv4</span>), свой для
              каждого хоста
            </li>
            <li>
              <strong>Дни</strong> — окно <span className="font-mono">ago(Nd)</span>, только целое число дней (суффикс{" "}
              <span className="font-mono">d</span> добавляется сам)
            </li>
            <li>
              URL / TOKEN — в системных настройках (общие для всех хостов)
            </li>
          </ul>
        </div>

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

        <label className="block text-sm">
          HOST_IP * <span className="text-ink-600">(обязательно вводите / меняется по хосту)</span>
          <input
            className="input mt-1 font-mono"
            placeholder="10.0.0.15"
            value={hostIp}
            onChange={(e) => setHostIp(e.target.value)}
            required
          />
        </label>

        <label className="block text-sm">
          Дни (ago Nd) * <span className="text-ink-600">(только число дней)</span>
          <input
            className="input mt-1 max-w-[12rem]"
            type="number"
            min={1}
            max={3650}
            value={days}
            onChange={(e) => setDays(Number(e.target.value))}
            required
          />
          <div className="mt-1 font-mono text-xs text-ink-600">→ ago({Number(days) || 1}d)</div>
        </label>

        {selected && (
          <div className="text-sm text-ink-600 dark:text-paper-300">
            Профили: {(selected.profiles || []).map((p: any) => p.name).join(", ") || "не заданы — задайте на карточке хоста"}
          </div>
        )}

        {error && <div className="text-sm text-red-600">{error}</div>}

        <div className="flex flex-wrap gap-2">
          <button type="button" className="btn-ghost" disabled={busy || !siem?.configured} onClick={runPreview}>
            Предпросмотр Event ID
          </button>
          <button className="btn-primary" type="submit" disabled={busy || !siem?.configured}>
            {busy ? "Запрос…" : "Загрузить и проанализировать"}
          </button>
          <button type="button" className="btn-ghost" onClick={loadDebug}>
            Debug SIEM
          </button>
          <Link className="btn-ghost" to="/upload">
            Обычный CSV
          </Link>
        </div>

        {preview && (
          <div className="rounded-md bg-paper-100 p-3 text-sm dark:bg-ink-800">
            <div>
              Найдено Event ID: <span className="font-mono font-medium">{preview.count}</span> · ago({preview.ago}) ·{" "}
              {preview.host_ip}
            </div>
            <div className="mt-2 max-h-40 overflow-auto font-mono text-xs">
              {(preview.event_ids || []).join(", ")}
            </div>
            <pre className="mt-2 overflow-auto text-xs text-ink-600 dark:text-paper-300">{preview.query}</pre>
          </div>
        )}

        {debug && (
          <div className="rounded-md border border-amber-300 bg-amber-50 p-3 text-sm dark:border-amber-800 dark:bg-amber-950 dark:text-amber-100">
            <div className="font-medium">SIEM debug (временно)</div>
            <pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap font-mono text-xs">
              {JSON.stringify(debug, null, 2)}
            </pre>
            <p className="mt-2 text-xs">
              Логи API:{" "}
              <span className="font-mono">
                docker compose -f /opt/weba/deploy/docker-compose.yml logs -f --tail=200 api
              </span>
            </p>
          </div>
        )}
      </form>
    </div>
  );
}
