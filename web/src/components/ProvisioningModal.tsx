import { AlertTriangle, Check, Copy, Download, QrCode, ShieldAlert, X } from "lucide-react";
import QRCode from "qrcode";
import { useEffect, useState } from "react";
import type { PeerProvisionResponse } from "../api/types.ts";
import { sanitizeFilename } from "../utils/format.ts";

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
      // Fallback copy via temporary textarea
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

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm">
      <div className="flex max-h-[92vh] w-full max-w-3xl flex-col overflow-hidden rounded-xl border border-zinc-700 bg-zinc-900 shadow-2xl">
        <div className="flex items-center justify-between border-b border-zinc-800 px-5 py-4">
          <div className="flex items-center gap-3">
            <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-2">
              <QrCode className="h-5 w-5 text-amber-400" />
            </div>
            <div>
              <h3 className="text-base font-semibold text-zinc-100">{title}</h3>
              <p className="mt-0.5 text-xs text-zinc-400">
                <span className="font-semibold text-zinc-200">{peer.alias}</span>
                <span className="mx-1.5 text-zinc-600">•</span>
                <span className="font-mono text-emerald-400">{peer.tunnel_ip}</span>
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close provisioning modal"
            className="rounded-lg p-1.5 text-zinc-400 transition hover:bg-zinc-800 hover:text-zinc-200"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="overflow-y-auto p-5 space-y-5">
          <div className="flex items-start gap-3 rounded-lg border border-amber-500/40 bg-amber-500/10 p-4">
            <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-amber-400" />
            <div>
              <div className="text-xs font-bold uppercase tracking-wider text-amber-300">
                One-Time Secret Warning
              </div>
              <p className="mt-1 text-sm font-medium text-amber-100">
                {provisioning.one_time_warning}
              </p>
            </div>
          </div>

          <div className="grid gap-5 md:grid-cols-[260px_1fr]">
            <div className="flex flex-col items-center justify-center rounded-xl border border-zinc-800 bg-zinc-950 p-4">
              {qrDataUrl ? (
                <div className="rounded-lg bg-white p-2 shadow-inner">
                  <img
                    src={qrDataUrl}
                    alt={`WireGuard QR code for ${peer.alias}`}
                    className="h-[220px] w-[220px]"
                  />
                </div>
              ) : qrError ? (
                <div className="flex h-[220px] w-[220px] flex-col items-center justify-center gap-2 text-center text-xs text-rose-400">
                  <AlertTriangle className="h-6 w-6" />
                  <span>{qrError}</span>
                </div>
              ) : (
                <div className="flex h-[220px] w-[220px] items-center justify-center text-xs text-zinc-500">
                  Rendering QR...
                </div>
              )}
              <span className="mt-3 text-center text-[11px] text-zinc-500">
                Generated locally in browser • Never leaves device
              </span>
            </div>

            <div className="flex min-w-0 flex-col">
              <div className="mb-2 flex items-center justify-between">
                <span className="font-mono text-xs font-medium text-zinc-400">
                  {sanitizeFilename(peer.alias)}.conf
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={handleCopy}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-800 px-3 py-1.5 text-xs font-medium text-zinc-200 transition hover:bg-zinc-700"
                  >
                    {copied ? (
                      <>
                        <Check className="h-3.5 w-3.5 text-emerald-400" />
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
              <pre className="flex-1 overflow-x-auto rounded-xl border border-zinc-800 bg-zinc-950 p-4 font-mono text-xs leading-relaxed text-zinc-200">
                {provisioning.client_config}
              </pre>
            </div>
          </div>
        </div>

        <div className="flex items-center justify-between border-t border-zinc-800 bg-zinc-950/60 px-5 py-3.5">
          <span className="text-xs text-zinc-400">
            You can rotate keys later if you lose this configuration.
          </span>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-zinc-700 bg-zinc-800 px-4 py-2 text-xs font-semibold text-zinc-100 transition hover:bg-zinc-700"
          >
            Done — I Have Saved This Config
          </button>
        </div>
      </div>
    </div>
  );
}
