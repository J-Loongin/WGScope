import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  Flame,
  KeyRound,
  Lock,
  Shield,
  ShieldAlert,
} from "lucide-react";
import QRCode from "qrcode";
import { useEffect, useState, type FormEvent } from "react";
import { ApiError, api } from "../api/client.ts";
import type { ClaimShareLinkResponse, ShareLinkMetadata } from "../api/types.ts";
import { formatDateTime, sanitizeFilename } from "../utils/format.ts";
import { ThemeToggle } from "./ThemeToggle.tsx";

interface ShareClaimPageProps {
  token: string;
}

export function ShareClaimPage({ token }: ShareClaimPageProps) {
  const [meta, setMeta] = useState<ShareLinkMetadata | null>(null);
  const [claimed, setClaimed] = useState<ClaimShareLinkResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [claiming, setClaiming] = useState(false);
  const [passcode, setPasscode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    api
      .inspectShareLink(token)
      .then((res) => {
        if (active) setMeta(res);
      })
      .catch((err) => {
        if (active) {
          setError(
            err instanceof ApiError
              ? err.message
              : "This one-time provisioning link is invalid, expired, or already claimed.",
          );
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [token]);

  useEffect(() => {
    if (!claimed) return;
    let cancelled = false;
    QRCode.toDataURL(claimed.client_config, {
      errorCorrectionLevel: "M",
      margin: 2,
      width: 240,
      color: { dark: "#09090b", light: "#ffffff" },
    })
      .then((url) => {
        if (!cancelled) setQrDataUrl(url);
      })
      .catch(() => {
        if (!cancelled) setQrDataUrl(null);
      });
    return () => {
      cancelled = true;
    };
  }, [claimed]);

  async function handleClaim(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (meta?.requires_passcode && !passcode.trim()) {
      setError("Passcode is required to reveal this configuration.");
      return;
    }

    setClaiming(true);
    try {
      const res = await api.claimShareLink(token, passcode);
      setClaimed(res);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
        if (err.status === 404) {
          setMeta(null);
        }
      } else {
        setError("Failed to claim configuration.");
      }
    } finally {
      setClaiming(false);
    }
  }

  async function handleCopy() {
    if (!claimed) return;
    try {
      await navigator.clipboard.writeText(claimed.client_config);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      const textarea = document.createElement("textarea");
      textarea.value = claimed.client_config;
      document.body.appendChild(textarea);
      textarea.select();
      document.execCommand("copy");
      document.body.removeChild(textarea);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  }

  function handleDownload() {
    if (!claimed) return;
    const filename = `${sanitizeFilename(claimed.peer_alias)}.conf`;
    const blob = new Blob([claimed.client_config], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }

  return (
    <div className="relative flex min-h-screen flex-col items-center justify-center bg-canvas px-4 py-10">
      <div className="absolute right-4 top-4 sm:right-6 sm:top-6">
        <ThemeToggle compact />
      </div>

      <div className="w-full max-w-2xl space-y-6">
        <div className="flex flex-col items-center text-center">
          <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-xl border border-emerald-500/30 bg-emerald-500/10">
            <Shield className="h-5 w-5 text-emerald-600 dark:text-emerald-400" />
          </div>
          <h1 className="text-xl font-semibold text-primary">WGScope One-Time Provisioning</h1>
          <p className="mt-1 text-xs text-secondary">
            Burn-after-reading WireGuard client configuration handoff
          </p>
        </div>

        <div className="rounded-xl border border-subtle bg-surface p-6 shadow-sm">
          {loading ? (
            <div className="py-10 text-center text-sm text-secondary">
              Checking share link status...
            </div>
          ) : claimed ? (
            <div className="space-y-5">
              <div className="flex items-start gap-3 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3.5 text-xs text-amber-900 dark:text-amber-100">
                <Flame className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
                <div>
                  <strong className="block">Link Burned Successfully</strong>
                  This configuration was removed from server memory. Save the file or scan the QR
                  code before closing this tab.
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-subtle pb-3">
                <div>
                  <div className="text-sm font-semibold text-primary">{claimed.peer_alias}</div>
                  <div className="font-mono text-xs text-secondary">{claimed.tunnel_ip}</div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void handleCopy()}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-subtle bg-surface px-3 py-1.5 text-xs font-medium text-secondary hover:border-strong hover:bg-surface-hover hover:text-primary"
                  >
                    {copied ? (
                      <>
                        <Check className="h-3.5 w-3.5 text-emerald-500" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5" />
                        Copy Config
                      </>
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={handleDownload}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Download .conf
                  </button>
                </div>
              </div>

              <div className="grid gap-5 md:grid-cols-[240px_1fr]">
                <div className="flex flex-col items-center justify-center rounded-xl border border-subtle bg-surface-subtle p-4">
                  {qrDataUrl ? (
                    <div className="rounded-lg border border-subtle bg-white p-2">
                      <img
                        src={qrDataUrl}
                        alt={`WireGuard QR for ${claimed.peer_alias}`}
                        className="h-[200px] w-[200px]"
                      />
                    </div>
                  ) : (
                    <span className="text-xs text-muted">QR unavailable</span>
                  )}
                </div>

                <pre className="overflow-x-auto rounded-xl border border-subtle bg-surface-subtle p-4 font-mono text-xs leading-relaxed text-primary">
                  {claimed.client_config}
                </pre>
              </div>
            </div>
          ) : meta ? (
            <form onSubmit={handleClaim} className="space-y-4">
              <div className="rounded-lg border border-subtle bg-surface-subtle p-4">
                <div className="flex items-center justify-between gap-3">
                  <div>
                    <div className="text-xs text-muted">Device Alias</div>
                    <div className="text-sm font-semibold text-primary">{meta.peer_alias}</div>
                  </div>
                  <div className="text-right">
                    <div className="text-xs text-muted">Tunnel IP</div>
                    <div className="font-mono text-xs text-primary">{meta.tunnel_ip}</div>
                  </div>
                </div>
                <div className="mt-2 border-t border-subtle pt-2 text-[11px] text-secondary">
                  Expires at: <span className="font-mono">{formatDateTime(meta.expires_at)}</span>
                </div>
              </div>

              <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-900 dark:text-amber-100">
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
                <span>
                  Clicking the button below reveals your WireGuard private key and permanently
                  destroys this link.
                </span>
              </div>

              {meta.requires_passcode && (
                <div>
                  <label
                    htmlFor="share-passcode"
                    className="mb-1.5 flex items-center gap-1.5 text-xs font-medium uppercase tracking-wider text-secondary"
                  >
                    <Lock className="h-3.5 w-3.5" />
                    Passcode Required
                  </label>
                  <input
                    id="share-passcode"
                    type="password"
                    value={passcode}
                    onChange={(e) => setPasscode(e.target.value)}
                    placeholder="Enter passcode provided by admin"
                    className="w-full rounded-lg border border-subtle bg-input px-3 py-2 text-sm text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
                  />
                </div>
              )}

              {error && (
                <div className="flex items-center gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-700 dark:text-rose-200">
                  <AlertTriangle className="h-4 w-4 shrink-0 text-rose-500" />
                  <span>{error}</span>
                </div>
              )}

              <button
                type="submit"
                disabled={claiming}
                className="flex w-full items-center justify-center gap-2 rounded-lg bg-emerald-600 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-emerald-500 disabled:opacity-50"
              >
                <KeyRound className="h-4 w-4" />
                {claiming ? "Revealing..." : "Reveal & Burn Configuration"}
              </button>
            </form>
          ) : (
            <div className="py-8 text-center">
              <AlertTriangle className="mx-auto h-9 w-9 text-rose-500" />
              <h2 className="mt-3 text-sm font-semibold text-primary">Link Unavailable</h2>
              <p className="mt-1 text-xs text-secondary">
                {error ??
                  "This share link does not exist, has expired, or has already been claimed."}
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
