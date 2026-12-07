import { AlertCircle, Lock, Shield, Terminal, UserCheck } from "lucide-react";
import { useState, type FormEvent } from "react";
import { ApiError, api } from "../api/client.ts";
import type { DriverMode } from "../api/types.ts";
import { DriverModeBadge } from "./StatusBadges.tsx";
import { ThemeToggle } from "./ThemeToggle.tsx";

interface AuthGateProps {
  initialized: boolean;
  driverMode: DriverMode | null;
  onAuthenticated: (username: string) => void;
}

export function AuthGate({ initialized, driverMode, onAuthenticated }: AuthGateProps) {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [totpStep, setTotpStep] = useState(false);
  const [totpCode, setTotpCode] = useState("");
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
    if (!isSetup && totpStep && !totpCode.trim()) {
      setError("Enter your 6-digit authenticator code or recovery code.");
      return;
    }

    setSubmitting(true);
    try {
      const res = isSetup
        ? await api.setupAdmin(trimmedUsername, password)
        : await api.login(trimmedUsername, password, totpStep ? totpCode : undefined);
      onAuthenticated(res.username);
    } catch (err) {
      if (err instanceof ApiError && err.code === "TOTP_REQUIRED") {
        setTotpStep(true);
        setError(null);
      } else if (err instanceof ApiError) {
        setError(`${err.message} (${err.code})`);
      } else {
        setError("Unable to connect to WGScope server.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="relative flex min-h-screen flex-col items-center justify-center bg-canvas px-4 py-12">
      <div className="pointer-events-none fixed inset-0 bg-[radial-gradient(ellipse_at_top,_rgba(16,185,129,0.08),_transparent_55%)]" />

      <div className="absolute right-4 top-4 z-10 sm:right-6 sm:top-6">
        <ThemeToggle compact />
      </div>

      <div className="relative w-full max-w-md">
        <div className="mb-8 flex flex-col items-center text-center">
          <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-emerald-500/30 bg-emerald-500/10 shadow-xs dark:shadow-none">
            <Shield className="h-6 w-6 text-emerald-600 dark:text-emerald-400" />
          </div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-2xl font-semibold tracking-tight text-primary">WGScope</h1>
            {driverMode && <DriverModeBadge mode={driverMode} />}
          </div>
          <p className="mt-1.5 text-[13px] text-secondary">
            WireGuard Infrastructure &amp; Peer Control Plane
          </p>
        </div>

        <div className="rounded-xl border border-subtle bg-surface p-6 shadow-sm dark:shadow-2xl">
          <div className="mb-5 flex items-start gap-3 border-b border-subtle pb-4">
            <div className="mt-0.5 rounded-lg border border-subtle bg-surface-subtle p-2 text-secondary">
              {isSetup ? (
                <UserCheck className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <Lock className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
              )}
            </div>
            <div>
              <h2 className="text-base font-semibold text-primary">
                {isSetup ? "Initial Admin Setup" : "Operator Sign In"}
              </h2>
              <p className="mt-0.5 text-xs text-secondary">
                {isSetup
                  ? "Create the single administrator account to initialize WGScope."
                  : "Authenticate to manage wg0, peers, and nftables isolation."}
              </p>
            </div>
          </div>

          {error && (
            <div className="mb-4 flex items-start gap-2.5 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-700 dark:text-rose-200">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-500 dark:text-rose-400" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {!isSetup && totpStep ? (
              <>
                <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/10 p-3 text-xs text-primary">
                  Password verified for <span className="font-mono font-semibold">{username}</span>.
                  Enter the 6-digit code from your authenticator app or a recovery code.
                </div>
                <div>
                  <label
                    htmlFor="auth-totp-code"
                    className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
                  >
                    Authenticator / Recovery Code
                  </label>
                  <input
                    id="auth-totp-code"
                    type="text"
                    autoFocus
                    autoComplete="one-time-code"
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                    disabled={submitting}
                    placeholder="123456 or XXXX-XXXX"
                    className="w-full rounded-lg border border-subtle bg-input px-3 py-2 font-mono text-sm text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
                  />
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={submitting}
                    onClick={() => {
                      setTotpStep(false);
                      setTotpCode("");
                      setError(null);
                    }}
                    className="rounded-lg border border-subtle bg-surface px-4 py-2.5 text-xs font-medium text-secondary hover:border-strong hover:bg-surface-hover hover:text-primary"
                  >
                    Back
                  </button>
                  <button
                    type="submit"
                    disabled={submitting}
                    className="flex flex-1 items-center justify-center gap-2 rounded-lg bg-emerald-600 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    <Lock className="h-4 w-4" />
                    {submitting ? "Verifying..." : "Verify & Sign In"}
                  </button>
                </div>
              </>
            ) : (
              <>
                <div>
                  <label
                    htmlFor="auth-username"
                    className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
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
                    className="w-full rounded-lg border border-subtle bg-input px-3 py-2 font-mono text-sm text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
                  />
                </div>

                <div>
                  <label
                    htmlFor="auth-password"
                    className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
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
                    className="w-full rounded-lg border border-subtle bg-input px-3 py-2 text-sm text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
                  />
                </div>

                {isSetup && (
                  <div>
                    <label
                      htmlFor="auth-confirm-password"
                      className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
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
                      className="w-full rounded-lg border border-subtle bg-input px-3 py-2 text-sm text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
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
              </>
            )}
          </form>
        </div>
      </div>
    </div>
  );
}
