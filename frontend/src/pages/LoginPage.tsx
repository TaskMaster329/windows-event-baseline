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
    <div className="flex min-h-screen items-center justify-center bg-paper-100 p-4 dark:bg-ink-950">
      <form
        className="panel w-full max-w-md space-y-4 p-6"
        onSubmit={onSubmit}
        autoComplete="off"
        data-lpignore="true"
        data-1p-ignore="true"
        data-bwignore="true"
      >
        <div>
          <div className="text-xs uppercase tracking-[0.2em] text-slate-500">WEBA</div>
          <h1 className="text-2xl font-semibold">Вход</h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Каждая организация видит только свои хосты и анализы.
          </p>
        </div>
        {/* Hidden decoys reduce aggressive browser/password-manager autofill into real fields. */}
        <input type="text" name="username" autoComplete="username" className="hidden" tabIndex={-1} aria-hidden="true" />
        <input type="password" name="password" autoComplete="current-password" className="hidden" tabIndex={-1} aria-hidden="true" />
        <label className="block text-sm">
          Email
          <input
            className="input mt-1"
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
        <label className="block text-sm">
          Пароль
          <input
            className="input mt-1"
            type="password"
            name="weba-login-secret"
            autoComplete="new-password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </label>
        {error && <div className="rounded-md bg-red-50 p-3 text-sm text-red-700 dark:bg-red-950 dark:text-red-200">{error}</div>}
        <button className="btn-primary w-full" disabled={busy} type="submit">
          {busy ? "Вход…" : "Войти"}
        </button>
      </form>
    </div>
  );
}
