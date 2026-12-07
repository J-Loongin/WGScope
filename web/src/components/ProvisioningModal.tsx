import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  Flame,
  Link2,
  QrCode,
  ShieldAlert,
  X,
} from "lucide-react";
import QRCode from "qrcode";
import { useEffect, useState } from "react";
import { ApiError, api } from "../api/client.ts";
import type { CreateShareLinkResponse, PeerProvisionResponse } from "../api/types.ts";
import { formatDateTime, sanitizeFilename } from "../utils/format.ts";
import { SelectDropdown, type SelectOption } from "./SelectDropdown.tsx";

const SHARE_TTL_OPTIONS: SelectOption[] = [
  { value: "300", label: "5 minutes" },
  { value: "900", label: "15 minutes", sublabel: "Default" },
  { value: "3600", label: "1 hour" },
  { value: "86400", label: "24 hours" },
];

interface ProvisioningModalProps {
  data: PeerProvisionResponse;
  title?: string;
  onClose: () => void;
}

export function ProvisioningModal({
  data,
  title = "One-Time Peer Provisioning",
  onClose,
}: ProvisioningModalProps) {
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);
  const [qrError, setQrError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  // One-time share link drawer state
  const [shareOpen, setShareOpen] = useState(false);
  const [shareTtl, setShareTtl] = useState("900");
  const [sharePasscode, setSharePasscode] = useState("");
  const [creatingShare, setCreatingShare] = useState(false);
  const [shareError, setShareError] = useState<string | null>(null);
  const [shareResult, setShareResult] = useState<CreateShareLinkResponse | null>(null);
  const [copiedShareUrl, setCopiedShareUrl] = useState(false);

  const { peer, provisioning } = data;

  useEffect(() => {
    let cancelled = false;
    QRCode.toDataURL(provisioning.client_config, {
      errorCorrectionLevel: "M",
      margin: 2,
      width: 260,
      color: {
        dark: "#09090b",
        light: "#ffffff",
      },
    })
      .then((url) => {
        if (!cancelled) {
          setQrDataUrl(url);
          setQrError(null);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setQrError("Failed to generate QR code locally.");
        }
      });

    return () => {
      cancelled = true;
    };
  }, [provisioning.client_config]);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(provisioning.client_config);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      const textarea = document.createElement("textarea");
      textarea.value = provisioning.client_config;
      document.body.appendChild(textarea);
      textarea.select();
      document.execCommand("copy");
      document.body.removeChild(textarea);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  }

  function handleDownload() {
    const filename = `${sanitizeFilename(peer.alias)}.conf`;
    const blob = new Blob([provisioning.client_config], {
      type: "text/plain;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }

  async function handleGenerateShareLink() {
    setShareError(null);
    setCreatingShare(true);
    try {
      const res = await api.createShareLink(peer.id, {
        client_config: provisioning.client_config,
        ttl_secs: Number.parseInt(shareTtl, 10) || 900,
        ...(sharePasscode.trim() ? { passcode: sharePasscode.trim() } : {}),
      });
      setShareResult(res);
    } catch (err) {
      setShareError(err instanceof ApiError ? err.message : "Failed to create share link.");
    } finally {
      setCreatingShare(false);
    }
  }

  const shareUrl = shareResult ? `${window.location.origin}/share/${shareResult.token}` : "";

  async function handleCopyShareUrl() {
    if (!shareUrl) return;
    try {
      await navigator.clipboard.writeText(shareUrl);
      setCopiedShareUrl(true);
      setTimeout(() => setCopiedShareUrl(false), 2000);
    } catch {
      const textarea = document.createElement("textarea");
      textarea.value = shareUrl;
      document.body.appendChild(textarea);
      textarea.select();
      document.execCommand("copy");
      document.body.removeChild(textarea);
      setCopiedShareUrl(true);
      setTimeout(() => setCopiedShareUrl(false), 2000);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm dark:bg-black/80">
      <div className="flex max-h-[92vh] w-full max-w-3xl flex-col overflow-hidden rounded-xl border border-strong bg-surface shadow-2xl">
        <div className="flex items-center justify-between border-b border-subtle px-5 py-4">
          <div className="flex items-center gap-3">
            <div className="rounded-lg border border-amber-500/25 bg-amber-500/10 p-2">
              <QrCode className="h-5 w-5 text-amber-600 dark:text-amber-400" />
            </div>
            <div>
              <h3 className="text-base font-semibold text-primary">{title}</h3>
              <p className="mt-0.5 text-xs text-secondary">
                <span className="font-semibold text-primary">{peer.alias}</span>
                <span className="mx-1.5 text-muted">•</span>
                <span className="font-mono text-secondary">{peer.tunnel_ip}</span>
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close provisioning modal"
            className="rounded-lg p-1.5 text-muted transition hover:bg-surface-hover hover:text-primary"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="space-y-5 overflow-y-auto p-5">
          <div className="flex items-start gap-3 rounded-lg border border-amber-500/35 bg-amber-500/10 p-4">
            <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-amber-600 dark:text-amber-400" />
            <div>
              <div className="text-xs font-bold uppercase tracking-wider text-amber-800 dark:text-amber-300">
                One-Time Secret Warning
              </div>
              <p className="mt-1 text-sm font-medium text-amber-900 dark:text-amber-100">
                {provisioning.one_time_warning}
              </p>
            </div>
          </div>

          <div className="grid gap-5 md:grid-cols-[260px_1fr]">
            <div className="flex flex-col items-center justify-center rounded-xl border border-subtle bg-surface-subtle p-4">
              {qrDataUrl ? (
                <div className="rounded-lg border border-subtle bg-white p-2 shadow-xs">
                  <img
                    src={qrDataUrl}
                    alt={`WireGuard QR code for ${peer.alias}`}
                    className="h-[220px] w-[220px]"
                  />
                </div>
              ) : qrError ? (
                <div className="flex h-[220px] w-[220px] flex-col items-center justify-center gap-2 text-center text-xs text-rose-600 dark:text-rose-400">
                  <AlertTriangle className="h-6 w-6" />
                  <span>{qrError}</span>
                </div>
              ) : (
                <div className="flex h-[220px] w-[220px] items-center justify-center text-xs text-muted">
                  Rendering QR...
                </div>
              )}
              <span className="mt-3 text-center text-[11px] text-muted">
                Generated locally in browser • Never leaves device
              </span>
            </div>

            <div className="flex min-w-0 flex-col">
              <div className="mb-2 flex items-center justify-between">
                <span className="font-mono text-xs font-medium text-secondary">
                  {sanitizeFilename(peer.alias)}.conf
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={handleCopy}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-subtle bg-surface px-3 py-1.5 text-xs font-medium text-secondary transition hover:border-strong hover:bg-surface-hover hover:text-primary"
                  >
                    {copied ? (
                      <>
                        <Check className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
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
                    className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white transition hover:bg-emerald-500"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Download .conf
                  </button>
                </div>
              </div>
              <pre className="flex-1 overflow-x-auto rounded-xl border border-subtle bg-surface-subtle p-4 font-mono text-xs leading-relaxed text-primary">
                {provisioning.client_config}
              </pre>
            </div>
          </div>

          {/* One-Time Burn-after-Reading Share Link */}
          <div className="rounded-xl border border-subtle bg-surface-subtle p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Link2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
                <div>
                  <div className="text-xs font-semibold text-primary">
                    One-Time Burn-after-Reading Share Link
                  </div>
                  <div className="text-[11px] text-secondary">
                    Stored in server RAM only. Self-destructs immediately after first claim.
                  </div>
                </div>
              </div>
              {!shareOpen && (
                <button
                  type="button"
                  onClick={() => setShareOpen(true)}
                  className="rounded-lg border border-strong bg-surface px-3 py-1.5 text-xs font-medium text-primary transition hover:bg-surface-hover"
                >
                  Create Share Link
                </button>
              )}
            </div>

            {shareOpen && (
              <div className="mt-3 space-y-3 border-t border-subtle pt-3">
                {!shareResult ? (
                  <div className="grid gap-3 sm:grid-cols-[180px_1fr_auto] sm:items-end">
                    <div>
                      <label className="mb-1 block text-[11px] font-medium text-secondary">
                        Expires In
                      </label>
                      <SelectDropdown
                        value={shareTtl}
                        options={SHARE_TTL_OPTIONS}
                        onChange={setShareTtl}
                      />
                    </div>
                    <div>
                      <label
                        htmlFor="share-link-passcode"
                        className="mb-1 block text-[11px] font-medium text-secondary"
                      >
                        Optional Passcode (4+ chars)
                      </label>
                      <input
                        id="share-link-passcode"
                        type="text"
                        value={sharePasscode}
                        onChange={(e) => setSharePasscode(e.target.value)}
                        placeholder="Leave blank for link-only"
                        className="w-full rounded-lg border border-subtle bg-input px-3 py-2 text-xs text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none"
                      />
                    </div>
                    <button
                      type="button"
                      disabled={creatingShare}
                      onClick={() => void handleGenerateShareLink()}
                      className="rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500 disabled:opacity-50"
                    >
                      {creatingShare ? "Creating..." : "Generate Link"}
                    </button>
                  </div>
                ) : (
                  <div className="space-y-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="inline-flex items-center gap-1 rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[10px] font-semibold text-amber-700 dark:text-amber-300">
                        <Flame className="h-3 w-3" />
                        Burn-after-reading
                      </span>
                      <span className="text-[11px] text-secondary">
                        Expires {formatDateTime(shareResult.expires_at)}
                        {shareResult.requires_passcode ? " · Passcode protected" : ""}
                      </span>
                    </div>
                    <div className="flex items-center gap-2">
                      <input
                        type="text"
                        readOnly
                        value={shareUrl}
                        className="flex-1 rounded-lg border border-subtle bg-input px-3 py-1.5 font-mono text-xs text-primary focus:outline-none"
                      />
                      <button
                        type="button"
                        onClick={() => void handleCopyShareUrl()}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-strong bg-surface px-3 py-1.5 text-xs font-medium text-primary hover:bg-surface-hover"
                      >
                        {copiedShareUrl ? (
                          <>
                            <Check className="h-3.5 w-3.5 text-emerald-500" />
                            Copied
                          </>
                        ) : (
                          <>
                            <Copy className="h-3.5 w-3.5" />
                            Copy Link
                          </>
                        )}
                      </button>
                    </div>
                  </div>
                )}

                {shareError && (
                  <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-700 dark:text-rose-200">
                    {shareError}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>

        <div className="flex items-center justify-between border-t border-subtle bg-surface-subtle px-5 py-3.5">
          <span className="text-xs text-secondary">
            You can rotate keys later if you lose this configuration.
          </span>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-strong bg-surface px-4 py-2 text-xs font-semibold text-primary transition hover:bg-surface-hover"
          >
            Done — I Have Saved This Config
          </button>
        </div>
      </div>
    </div>
  );
}
