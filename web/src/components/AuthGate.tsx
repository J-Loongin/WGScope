import { AlertCircle, Lock, Shield, Terminal, UserCheck } from "lucide-react";
import { useState, type FormEvent } from "react";
import { ApiError, api } from "../api/client.ts";
import type { DriverMode } from "../api/types.ts";
import { DriverModeBadge } from "./StatusBadges.tsx";

interface AuthGateProps {
  initialized: boolean;
  driverMode: DriverMode | null;
  onAuthenticated: (username: string) => void;
}

export function AuthGate({ initialized, driverMode, onAuthenticated }: AuthGateProps) {
  const [username, setUsername] = useState(initialized ? "admin" : "admin");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const isSetup = !initialized;

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);

    const trimmedUsername = username.trim();
    if (!trimmedUsername) {
      setError("Username is required.");
      return;
    }
    if (trimmedUsername.length > 64) {
      setError("Username must be at most 64 characters.");
      return;
    }
    if (password.length < 8) {
      setError("Password must be at least 8 characters.");
      return;
    }
    if (isSetup && password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }

    setSubmitting(true);
    try {
      const res = isSetup
        ? await api.setupAdmin(trimmedUsername, password)
        : await api.login(trimmedUsername, password);
      onAuthenticated(res.username);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.message} (${err.code})`);
      } else {
        setError("Unable to connect to WGScope server.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-zinc-950 px-4 py-12">
      <div className="pointer-events-none fixed inset-0 bg-[radial-gradient(ellipse_at_top,_rgba(16,185,129,0.08),_transparent_55%)]" />

      <div className="relative w-full max-w-md">
        <div className="mb-8 flex flex-col items-center text-center">
          <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-emerald-500/30 bg-emerald-500/10 shadow-lg shadow-emerald-950/50">
            <Shield className="h-6 w-6 text-emerald-400" />
          </div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-2xl font-semibold tracking-tight text-zinc-100">WGScope</h1>
            {driverMode && <DriverModeBadge mode={driverMode} />}
          </div>
          <p className="mt-1.5 text-sm text-zinc-400">
            WireGuard Infrastructure &amp; Peer Control Plane
          </p>
        </div>

        <div className="rounded-xl border border-zinc-800 bg-zinc-900/80 p-6 shadow-2xl backdrop-blur">
          <div className="mb-5 flex items-start gap-3 border-b border-zinc-800 pb-4">
            <div className="mt-0.5 rounded-lg border border-zinc-700 bg-zinc-800 p-2 text-zinc-300">
              {isSetup ? (
                <UserCheck className="h-4 w-4 text-emerald-400" />
              ) : (
                <Lock className="h-4 w-4 text-emerald-400" />
              )}
            </div>
            <div>
              <h2 className="text-base font-semibold text-zinc-100">
                {isSetup ? "Initial Admin Setup" : "Operator Sign In"}
              </h2>
              <p className="mt-0.5 text-xs text-zinc-400">
                {isSetup
                  ? "Create the single administrator account to initialize WGScope."
                  : "Authenticate to manage wg0, peers, and nftables isolation."}
              </p>
            </div>
          </div>

          {error && (
            <div className="mb-4 flex items-start gap-2.5 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label
                htmlFor="auth-username"
                className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-zinc-400"
              >
                Username
              </label>
              <input
                id="auth-username"
                type="text"
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                disabled={submitting}
                placeholder="admin"
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-sm text-zinc-100 placeholder-zinc-600 focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/40"
              />
            </div>

            <div>
              <label
                htmlFor="auth-password"
                className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-zinc-400"
              >
                Password
              </label>
              <input
                id="auth-password"
                type="password"
                autoComplete={isSetup ? "new-password" : "current-password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                disabled={submitting}
                placeholder={isSetup ? "Minimum 8 characters" : "Enter password"}
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 placeholder-zinc-600 focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/40"
              />
            </div>

            {isSetup && (
              <div>
                <label
                  htmlFor="auth-confirm-password"
                  className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-zinc-400"
                >
                  Confirm Password
                </label>
                <input
                  id="auth-confirm-password"
                  type="password"
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  disabled={submitting}
                  placeholder="Re-enter password"
                  className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 placeholder-zinc-600 focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/40"
                />
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-emerald-600 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Terminal className="h-4 w-4" />
              {submitting
                ? isSetup
                  ? "Initializing..."
                  : "Authenticating..."
                : isSetup
                  ? "Create Admin Account"
                  : "Sign In"}
            </button>
          </form>
        </div>
      </div>
    </div>
  );
}
