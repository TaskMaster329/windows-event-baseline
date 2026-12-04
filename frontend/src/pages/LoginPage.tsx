import { FormEvent, useState } from "react";
import { Navigate } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";

export default function LoginPage() {
  const { authMode, token, setSession, ready } = useAuth();
  const [email, setEmail] = useState("admin@weba.local");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  if (ready && (authMode === "none" || token)) {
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
        body: JSON.stringify({ email, password }),
      });
      setSession(result.access_token, result.user, result.organizations?.[0]?.id);
    } catch (err: any) {
      setError(err.message || "Ошибка входа");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-[radial-gradient(circle_at_top,#e8ece8,#f5f3ef_55%)] p-4 dark:bg-[radial-gradient(circle_at_top,#1a2330,#0f1419_60%)]">
      <form className="panel w-full max-w-md space-y-4 p-6" onSubmit={onSubmit}>
        <div>
          <div className="text-xs uppercase tracking-[0.2em] text-slate-500">WEBA</div>
          <h1 className="text-2xl font-semibold">Вход</h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Каждая организация видит только свои хосты и анализы.
          </p>
        </div>
        <label className="block text-sm">
          Email
          <input className="input mt-1" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
        </label>
        <label className="block text-sm">
          Пароль
          <input
            className="input mt-1"
            type="password"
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
