import { FormEvent, useState } from "react";
import { Navigate } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";

export default function LoginPage() {
  const { authMode, token, setSession, refreshMe, ready, permissions } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  // Wait until permissions are present so we do not land on "Нет доступа".
  if (ready && !busy && (authMode === "none" || (token && permissions.length > 0))) {
    return <Navigate to="/" replace />;
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      const result = await api("/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: email.trim(), password }),
      });
      setPassword("");
      const firstOrg = result.organizations?.[0]?.id as string | undefined;
      setSession(result.access_token, result.user, firstOrg, {
        role: result.role ?? null,
        permissions: Array.isArray(result.permissions) ? result.permissions : [],
      });
      await refreshMe({ token: result.access_token, orgId: firstOrg ?? null });
    } catch (err: any) {
      setPassword("");
      setError(err.message || "Ошибка входа");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-shell relative flex min-h-screen items-center justify-center overflow-hidden p-4 text-paper-50">
      <div className="login-grid pointer-events-none absolute inset-0 opacity-70" aria-hidden />
      <div
        className="pointer-events-none absolute -left-24 top-1/4 h-72 w-72 rounded-full bg-accent-bright/20 blur-3xl animate-fade-in"
        aria-hidden
      />
      <div
        className="pointer-events-none absolute -right-16 bottom-10 h-80 w-80 rounded-full bg-accent/25 blur-3xl animate-fade-in"
        aria-hidden
      />

      <div className="relative z-10 grid w-full max-w-5xl items-center gap-10 lg:grid-cols-[1.1fr_0.9fr]">
        <div className="hidden animate-fade-up lg:block">
          <img src="/logo-512.png" alt="WEBA" className="mb-8 h-20 w-20 rounded-2xl shadow-lift" />
          <div className="font-sans text-5xl font-extrabold tracking-tight text-white">WEBA</div>
          <p className="mt-3 max-w-md text-lg leading-relaxed text-paper-300">
            Windows Event Baseline Analyzer — контроль полноты сбора логов и compliance по хостам.
          </p>
          <div className="mt-8 flex flex-wrap gap-3 text-xs font-semibold uppercase tracking-[0.16em] text-accent-bright/90">
            <span>SOC Platform</span>
            <span className="text-ink-600">·</span>
            <span>Baseline</span>
            <span className="text-ink-600">·</span>
            <span>ОАЦ / SIEM</span>
          </div>
        </div>

        <form
          className="animate-fade-up rounded-2xl border border-white/10 bg-white/95 p-7 text-ink-900 shadow-lift backdrop-blur-md dark:bg-ink-900/90 dark:text-paper-100"
          style={{ animationDelay: "80ms" }}
          onSubmit={onSubmit}
          autoComplete="off"
          data-lpignore="true"
          data-1p-ignore="true"
          data-bwignore="true"
        >
          <div className="mb-6 flex items-center gap-3 lg:hidden">
            <img src="/logo-64.png" alt="" className="h-11 w-11 rounded-xl" />
            <div>
              <div className="text-lg font-extrabold tracking-tight">WEBA</div>
              <div className="text-[11px] font-semibold uppercase tracking-[0.16em] text-ink-600">SOC Platform</div>
            </div>
          </div>

          <div>
            <h1 className="text-2xl font-bold tracking-tight">Вход</h1>
            <p className="mt-1.5 text-sm leading-relaxed text-ink-600 dark:text-paper-300">
              Каждая организация видит только свои хосты и анализы.
            </p>
          </div>

          {/* Hidden decoys reduce aggressive browser/password-manager autofill into real fields. */}
          <input type="text" name="username" autoComplete="username" className="hidden" tabIndex={-1} aria-hidden="true" />
          <input type="password" name="password" autoComplete="current-password" className="hidden" tabIndex={-1} aria-hidden="true" />

          <div className="mt-6 space-y-4">
            <label className="block text-sm font-medium">
              Email
              <input
                className="input mt-1.5"
                type="text"
                name="weba-login-id"
                inputMode="email"
                autoComplete="off"
                autoCapitalize="off"
                autoCorrect="off"
                spellCheck={false}
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
            </label>
            <label className="block text-sm font-medium">
              Пароль
              <input
                className="input mt-1.5"
                type="password"
                name="weba-login-secret"
                autoComplete="new-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </label>
            {error && (
              <div className="rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-700 dark:border-red-900 dark:bg-red-950 dark:text-red-200">
                {error}
              </div>
            )}
            <button className="btn-primary w-full py-2.5" disabled={busy} type="submit">
              {busy ? "Вход…" : "Войти"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
