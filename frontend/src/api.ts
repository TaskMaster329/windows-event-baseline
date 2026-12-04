export async function api<T = any>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`/api${path}`, init);
  if (!response.ok) {
    let detail = response.statusText;
    try {
      const body = await response.json();
      detail = body.detail || JSON.stringify(body);
    } catch {
      /* ignore */
    }
    throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
  }
  if (response.status === 204) return undefined as T;
  const type = response.headers.get("content-type") || "";
  if (type.includes("application/json")) return response.json();
  return response as unknown as T;
}

export function downloadUrl(path: string) {
  window.open(`/api${path}`, "_blank");
}

export const severityClass: Record<string, string> = {
  critical: "bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-200",
  high: "bg-orange-100 text-orange-800 dark:bg-orange-950 dark:text-orange-200",
  medium: "bg-amber-100 text-amber-900 dark:bg-amber-950 dark:text-amber-100",
  low: "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-200",
};

export const statusClass: Record<string, string> = {
  present: "bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200",
  missing: "bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-200",
  unknown: "bg-violet-100 text-violet-800 dark:bg-violet-950 dark:text-violet-200",
  out_of_baseline: "bg-sky-100 text-sky-800 dark:bg-sky-950 dark:text-sky-200",
  not_applicable: "bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300",
  critical_gap: "bg-red-100 text-red-800",
  attention: "bg-orange-100 text-orange-800",
  partial: "bg-amber-100 text-amber-900",
  compliant: "bg-emerald-100 text-emerald-800",
  no_data: "bg-slate-100 text-slate-600",
};

export function scoreLabel(score: number | null | undefined) {
  if (score === null || score === undefined) return "—";
  return `${score}%`;
}
