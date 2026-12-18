import { useEffect, useMemo, useState } from "react";
import { api, severityClass } from "../api";
import OacButton from "../components/OacButton";
import { getPlatform, platformLabel } from "../platform";

type Category = {
  id: string;
  clause: string;
  title: string;
  orders: string[];
  rules: string[];
  notes?: string;
};

export default function EventsPage() {
  const platform = getPlatform();
  const [categories, setCategories] = useState<Category[]>([]);
  const [ruleCount, setRuleCount] = useState(0);
  const [items, setItems] = useState<any[]>([]);
  const [notice, setNotice] = useState("");
  const [selectedRule, setSelectedRule] = useState<{ category: Category; rule: string } | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<any>(null);
  const [q, setQ] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    setError("");
    if (platform === "linux") {
      api<{ categories: Category[]; rule_count?: number }>("/oac/catalog")
        .then((data) => {
          setCategories(data.categories || []);
          setRuleCount(
            data.rule_count ?? (data.categories || []).reduce((n, cat) => n + (cat.rules?.length || 0), 0)
          );
        })
        .catch((err: Error) => setError(err.message));
      return;
    }
    api<{ items: any[]; notice?: string }>(`/events${q ? `?q=${encodeURIComponent(q)}` : ""}`)
      .then((data) => {
        setItems(data.items || []);
        setNotice(data.notice || "");
      })
      .catch((err: Error) => setError(err.message));
  }, [platform, q]);

  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase();
    if (!needle || platform !== "linux") return categories;
    return categories
      .map((category) => {
        const titleHit = `${category.title} ${category.id}`.toLowerCase().includes(needle);
        const rules = (category.rules || []).filter((rule) => rule.toLowerCase().includes(needle));
        if (titleHit) return category;
        if (!rules.length) return null;
        return { ...category, rules };
      })
      .filter(Boolean) as Category[];
  }, [categories, q, platform]);

  if (platform === "windows") {
    return (
      <div className="space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h1 className="page-title">Каталог событий</h1>
            <p className="page-subtitle">
              Windows Event ID для режима {platformLabel()} (WEBA). {notice}
            </p>
          </div>
          <OacButton />
        </div>
        {error && <div className="rounded-md bg-red-50 p-3 text-sm text-red-800">{error}</div>}
        <input
          className="input max-w-xl"
          placeholder="Поиск Event ID / name / category / MITRE"
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
        <div className="grid gap-4 xl:grid-cols-[1.4fr_1fr]">
          <div className="panel overflow-x-auto">
            <table className="min-w-full text-sm">
              <thead className="bg-paper-100/80 text-left dark:bg-ink-800">
                <tr>
                  <th className="px-3 py-2">ID</th>
                  <th className="px-3 py-2">Name</th>
                  <th className="px-3 py-2">Channel</th>
                  <th className="px-3 py-2">Category</th>
                  <th className="px-3 py-2">Severity</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item: any) => (
                  <tr
                    key={item.id}
                    className="cursor-pointer border-t border-paper-200 hover:bg-paper-100/60 dark:border-ink-700 dark:hover:bg-ink-800"
                    onClick={() => setSelectedEvent(item)}
                  >
                    <td className="px-3 py-2 font-mono">{item.event_id}</td>
                    <td className="px-3 py-2">{item.name}</td>
                    <td className="px-3 py-2">{item.channel}</td>
                    <td className="px-3 py-2">{item.category}</td>
                    <td className="px-3 py-2">
                      <span className={`badge ${severityClass[item.default_severity] || ""}`}>{item.default_severity}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="panel h-fit p-4">
            <h2 className="mb-3 font-medium">Карточка события</h2>
            {!selectedEvent && <div className="text-sm text-ink-600">Выберите событие слева.</div>}
            {selectedEvent && (
              <div className="space-y-2 text-sm">
                <div className="text-lg font-semibold">
                  {selectedEvent.event_id} · {selectedEvent.name}
                </div>
                <div>Channel: {selectedEvent.channel || "—"}</div>
                <div>Provider: {selectedEvent.provider || "—"}</div>
                <div>Category: {selectedEvent.category}</div>
                <p>{selectedEvent.description}</p>
              </div>
            )}
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="page-title">Каталог событий</h1>
          <p className="page-subtitle">
            Правила SIEM для режима {platformLabel()} (LEBA), привязка к §3.1. Всего: {ruleCount}.
          </p>
        </div>
        <OacButton />
      </div>

      {error && <div className="rounded-md bg-red-50 p-3 text-sm text-red-800">{error}</div>}

      <input
        className="input max-w-xl"
        placeholder="Поиск по имени правила или пункту ОАЦ"
        value={q}
        onChange={(e) => setQ(e.target.value)}
      />

      <div className="grid gap-4 xl:grid-cols-[1.4fr_1fr]">
        <div className="space-y-3">
          {filtered.map((category) => (
            <div key={category.id} className="panel p-4">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <div>
                  <div className="font-medium">{category.title}</div>
                  <div className="text-xs text-ink-600 dark:text-paper-300">
                    §{category.clause} · {category.id}
                  </div>
                </div>
                <div className="text-sm text-ink-600">{(category.rules || []).length} правил</div>
              </div>
              <div className="mt-3 flex flex-wrap gap-2">
                {(category.rules || []).length === 0 && (
                  <span className="text-sm text-ink-600">Привязка не задана.</span>
                )}
                {(category.rules || []).map((rule) => (
                  <button
                    key={rule}
                    type="button"
                    className={`rounded-md px-2 py-1 text-left font-mono text-xs hover:bg-paper-100 dark:hover:bg-ink-800 ${
                      selectedRule?.rule === rule && selectedRule?.category.id === category.id
                        ? "bg-accent text-white hover:bg-accent"
                        : "bg-paper-100 dark:bg-ink-800"
                    }`}
                    onClick={() => setSelectedRule({ category, rule })}
                  >
                    {rule}
                  </button>
                ))}
              </div>
            </div>
          ))}
        </div>
        <div className="panel h-fit p-4">
          <h2 className="mb-3 font-medium">Карточка правила</h2>
          {!selectedRule && <div className="text-sm text-ink-600">Выберите правило слева.</div>}
          {selectedRule && (
            <div className="space-y-2 text-sm">
              <div className="break-all font-mono text-base font-semibold">{selectedRule.rule}</div>
              <div>
                Пункт ОАЦ: <span className="font-medium">{selectedRule.category.title}</span>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
