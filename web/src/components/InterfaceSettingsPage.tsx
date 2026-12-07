import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  FileCode2,
  Globe,
  KeyRound,
  RefreshCw,
  Route,
  Save,
  ServerCog,
  Shield,
  ShieldCheck,
  Smartphone,
  X,
} from "lucide-react";
import QRCode from "qrcode";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { ApiError, api } from "../api/client.ts";
import type { InterfaceResponse } from "../api/types.ts";
import { formatDateTime } from "../utils/format.ts";
import { SelectDropdown, type SelectOption } from "./SelectDropdown.tsx";
import { InterfaceStateBadge, IsolationBadge } from "./StatusBadges.tsx";

interface InterfaceSettingsPageProps {
  onInterfaceUpdated?: () => void;
}

export function InterfaceSettingsPage({ onInterfaceUpdated }: InterfaceSettingsPageProps) {
  const [iface, setIface] = useState<InterfaceResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Form state
  const [addressCidr, setAddressCidr] = useState("10.88.0.1/24");
  const [listenPort, setListenPort] = useState("51820");
  const [endpoint, setEndpoint] = useState("");
  const [dns, setDns] = useState("1.1.1.1");
  const [mtu, setMtu] = useState("1420");
  const [nftIsolateClients, setNftIsolateClients] = useState(true);
  const [natEnabled, setNatEnabled] = useState(false);
  const [natEgressInterface, setNatEgressInterface] = useState("");
  const [enableIpForward, setEnableIpForward] = useState(false);
  const [regenerateServerKey, setRegenerateServerKey] = useState(false);

  const [savingSettings, setSavingSettings] = useState(false);
  const [rebuilding, setRebuilding] = useState(false);

  // Config preview modal state
  const [previewOpen, setPreviewOpen] = useState(false);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewContent, setPreviewContent] = useState<string | null>(null);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [copiedPreview, setCopiedPreview] = useState(false);

  // Password change form state
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmNewPassword, setConfirmNewPassword] = useState("");
  const [pwSubmitting, setPwSubmitting] = useState(false);
  const [pwError, setPwError] = useState<string | null>(null);
  const [pwSuccess, setPwSuccess] = useState<string | null>(null);

  // Two-Factor Authentication (TOTP) state
  const [totpEnabled, setTotpEnabled] = useState(false);
  const [totpSetupData, setTotpSetupData] = useState<{
    secret: string;
    otpauth_uri: string;
    qrDataUrl: string | null;
  } | null>(null);
  const [totpVerifyCode, setTotpVerifyCode] = useState("");
  const [totpRecoveryCodes, setTotpRecoveryCodes] = useState<string[] | null>(null);
  const [copiedRecovery, setCopiedRecovery] = useState(false);
  const [disableTotpPassword, setDisableTotpPassword] = useState("");
  const [disableTotpCode, setDisableTotpCode] = useState("");
  const [totpSubmitting, setTotpSubmitting] = useState(false);
  const [totpError, setTotpError] = useState<string | null>(null);
  const [totpNotice, setTotpNotice] = useState<string | null>(null);

  const syncFormFromInterface = useCallback((data: InterfaceResponse) => {
    setIface(data);
    setAddressCidr(data.address_cidr || "10.88.0.1/24");
    setListenPort(String(data.listen_port || 51820));
    setEndpoint(data.endpoint || "");
    setDns(data.dns || "");
    setMtu(String(data.mtu || 1420));
    setNftIsolateClients(data.nft_isolate_clients);
    setNatEnabled(data.nat_enabled);
    setNatEgressInterface(data.nat_egress_interface || "");
    setEnableIpForward(data.ip_forward_enabled);
  }, []);

  const loadInterface = useCallback(async () => {
    try {
      const [data, authStatus] = await Promise.all([
        api.getInterface(),
        api.getAuthStatus().catch(() => null),
      ]);
      syncFormFromInterface(data);
      if (authStatus) {
        setTotpEnabled(Boolean(authStatus.totp_enabled));
      }
      setError(null);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.message} (${err.code})`);
      } else {
        setError("Failed to fetch interface configuration.");
      }
    } finally {
      setLoading(false);
    }
  }, [syncFormFromInterface]);

  useEffect(() => {
    void loadInterface();
  }, [loadInterface]);

  function parseNumericFields(): { port: number; parsedMtu: number } | null {
    const port = Number.parseInt(listenPort, 10);
    const parsedMtu = Number.parseInt(mtu, 10);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      setError("Listen port must be an integer between 1 and 65535.");
      return null;
    }
    if (!Number.isInteger(parsedMtu) || parsedMtu < 1280 || parsedMtu > 9000) {
      setError("MTU must be an integer between 1280 and 9000.");
      return null;
    }
    if (!addressCidr.trim()) {
      setError("Tunnel CIDR is required (e.g. 10.88.0.1/24).");
      return null;
    }
    if (!endpoint.trim()) {
      setError("Public endpoint IP or hostname is required.");
      return null;
    }
    return { port, parsedMtu };
  }

  async function handleSaveSettings(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);

    const parsed = parseNumericFields();
    if (!parsed) {
      return;
    }

    setSavingSettings(true);
    try {
      const updated = await api.updateInterface({
        listen_port: parsed.port,
        endpoint: endpoint.trim(),
        address_cidr: addressCidr.trim(),
        dns: dns.trim(),
        mtu: parsed.parsedMtu,
        nft_isolate_clients: nftIsolateClients,
        nat_enabled: natEnabled,
        nat_egress_interface: natEgressInterface.trim(),
        enable_ip_forward: enableIpForward || natEnabled,
      });
      syncFormFromInterface(updated);
      setNotice("Interface settings, routing, and nftables rules synced.");
      onInterfaceUpdated?.();
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.message} (${err.code})`);
      } else {
        setError("Failed to update interface settings.");
      }
    } finally {
      setSavingSettings(false);
    }
  }

  async function handleRebuild() {
    setError(null);
    setNotice(null);

    const parsed = parseNumericFields();
    if (!parsed) {
      return;
    }

    setRebuilding(true);
    try {
      const updated = await api.rebuildInterface({
        address_cidr: addressCidr.trim(),
        listen_port: parsed.port,
        endpoint: endpoint.trim(),
        dns: dns.trim(),
        mtu: parsed.parsedMtu,
        nft_isolate_clients: nftIsolateClients,
        nat_enabled: natEnabled,
        nat_egress_interface: natEgressInterface.trim(),
        enable_ip_forward: enableIpForward || natEnabled,
        regenerate_server_key: regenerateServerKey,
      });
      syncFormFromInterface(updated);
      setRegenerateServerKey(false);
      setNotice(
        iface?.configured
          ? "Interface wg0 rebuilt and synced with all enabled peers."
          : "Interface wg0 initialized and brought up.",
      );
      onInterfaceUpdated?.();
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.message} (${err.code})`);
      } else {
        setError("Failed to rebuild wg0 interface.");
      }
    } finally {
      setRebuilding(false);
    }
  }

  async function handleOpenConfigPreview() {
    setPreviewOpen(true);
    setPreviewLoading(true);
    setPreviewError(null);
    setPreviewContent(null);
    try {
      const res = await api.getConfigPreview();
      setPreviewContent(res.content);
    } catch (err) {
      if (err instanceof ApiError) {
        setPreviewError(`${err.message} (${err.code})`);
      } else {
        setPreviewError("Failed to load wg0.conf preview.");
      }
    } finally {
      setPreviewLoading(false);
    }
  }

  async function handleCopyPreview() {
    if (!previewContent) {
      return;
    }
    try {
      await navigator.clipboard.writeText(previewContent);
      setCopiedPreview(true);
      setTimeout(() => setCopiedPreview(false), 1800);
    } catch {
      // Ignore clipboard failure
    }
  }

  async function handleChangePassword(e: FormEvent) {
    e.preventDefault();
    setPwError(null);
    setPwSuccess(null);

    if (!currentPassword) {
      setPwError("Current password is required.");
      return;
    }
    if (newPassword.length < 8) {
      setPwError("New password must be at least 8 characters.");
      return;
    }
    if (newPassword !== confirmNewPassword) {
      setPwError("New passwords do not match.");
      return;
    }

    setPwSubmitting(true);
    try {
      await api.changePassword(currentPassword, newPassword);
      setCurrentPassword("");
      setNewPassword("");
      setConfirmNewPassword("");
      setPwSuccess("Admin password updated. All other active sessions have been revoked.");
    } catch (err) {
      if (err instanceof ApiError) {
        setPwError(`${err.message} (${err.code})`);
      } else {
        setPwError("Failed to update password.");
      }
    } finally {
      setPwSubmitting(false);
    }
  }

  async function handleStartTotpSetup() {
    setTotpError(null);
    setTotpNotice(null);
    setTotpRecoveryCodes(null);
    setTotpSubmitting(true);
    try {
      const res = await api.setupTotp();
      const qrDataUrl = await QRCode.toDataURL(res.otpauth_uri, {
        errorCorrectionLevel: "M",
        margin: 2,
        width: 200,
        color: { dark: "#09090b", light: "#ffffff" },
      }).catch(() => null);
      setTotpSetupData({
        secret: res.secret,
        otpauth_uri: res.otpauth_uri,
        qrDataUrl,
      });
      setTotpVerifyCode("");
    } catch (err) {
      setTotpError(err instanceof ApiError ? err.message : "Failed to initialize TOTP setup.");
    } finally {
      setTotpSubmitting(false);
    }
  }

  async function handleEnableTotp(e: FormEvent) {
    e.preventDefault();
    setTotpError(null);
    if (!totpVerifyCode.trim()) {
      setTotpError("Enter the 6-digit code from your authenticator app.");
      return;
    }
    setTotpSubmitting(true);
    try {
      const res = await api.enableTotp(totpVerifyCode);
      setTotpEnabled(true);
      setTotpSetupData(null);
      setTotpVerifyCode("");
      setTotpRecoveryCodes(res.recovery_codes);
      setTotpNotice("Two-factor authentication enabled. Save your one-time recovery codes now.");
    } catch (err) {
      setTotpError(err instanceof ApiError ? err.message : "Failed to verify TOTP code.");
    } finally {
      setTotpSubmitting(false);
    }
  }

  async function handleDisableTotp(e: FormEvent) {
    e.preventDefault();
    setTotpError(null);
    setTotpNotice(null);
    if (!disableTotpPassword || !disableTotpCode.trim()) {
      setTotpError("Both your admin password and a current 2FA/recovery code are required.");
      return;
    }
    setTotpSubmitting(true);
    try {
      await api.disableTotp(disableTotpPassword, disableTotpCode);
      setTotpEnabled(false);
      setTotpRecoveryCodes(null);
      setDisableTotpPassword("");
      setDisableTotpCode("");
      setTotpNotice("Two-factor authentication has been disabled.");
    } catch (err) {
      setTotpError(err instanceof ApiError ? err.message : "Failed to disable TOTP.");
    } finally {
      setTotpSubmitting(false);
    }
  }

  async function handleCopyRecoveryCodes() {
    if (!totpRecoveryCodes) return;
    const text = totpRecoveryCodes.join("\n");
    try {
      await navigator.clipboard.writeText(text);
      setCopiedRecovery(true);
      setTimeout(() => setCopiedRecovery(false), 2000);
    } catch {
      // Fallback ignored
    }
  }

  if (loading) {
    return (
      <div className="flex h-64 items-center justify-center rounded-xl border border-subtle bg-surface text-sm text-secondary">
        Loading wg0 interface configuration...
      </div>
    );
  }

  const detectedEgress = iface?.detected_egress_interface ?? null;
  const egressOptions: SelectOption[] = [
    {
      value: "",
      label: detectedEgress ? `Auto (${detectedEgress})` : "Auto (default route)",
      sublabel: "Recommended",
    },
    ...(iface?.available_egress_interfaces ?? []).map((name) => ({
      value: name,
      label: name,
      sublabel: name === detectedEgress ? "Default route" : "Host interface",
    })),
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-primary">
            Interface &amp; System Settings
          </h1>
          <p className="mt-0.5 text-[13px] text-secondary">
            Configure wg0 tunnel parameters, outbound NAT, nftables isolation, and credentials.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void handleOpenConfigPreview()}
          disabled={!iface?.configured}
          title={
            iface?.configured
              ? "Preview redacted wg0.conf"
              : "Configure wg0 first to preview config"
          }
          className="inline-flex items-center gap-2 rounded-lg border border-subtle bg-surface px-3.5 py-2 text-xs font-medium text-secondary shadow-xs transition hover:border-strong hover:bg-surface-hover hover:text-primary disabled:cursor-not-allowed disabled:opacity-40 dark:shadow-none"
        >
          <FileCode2 className="h-4 w-4 text-muted" />
          Preview Redacted wg0.conf
        </button>
      </div>

      {error && (
        <div className="flex items-center gap-2.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-700 dark:text-rose-200">
          <AlertTriangle className="h-4 w-4 shrink-0 text-rose-500 dark:text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {notice && (
        <div className="flex items-center gap-2.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-700 dark:text-emerald-200">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
          <span>{notice}</span>
        </div>
      )}

      {/* Interface Status & Configuration Form */}
      <div className="rounded-xl border border-subtle bg-surface shadow-xs dark:shadow-none">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-subtle px-5 py-4">
          <div className="flex items-center gap-3">
            <ServerCog className="h-5 w-5 text-emerald-600 dark:text-emerald-400" />
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-sm font-semibold text-primary">
                  {iface?.name ?? "wg0"}
                </span>
                {iface && <InterfaceStateBadge state={iface.state} />}
                {iface && (
                  <IsolationBadge enabled={iface.nft_isolate_clients} active={iface.nft_active} />
                )}
                {iface?.nat_enabled && (
                  <span
                    className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                      iface.nat_active
                        ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                        : "border-amber-500/25 bg-amber-500/10 text-amber-700 dark:text-amber-300"
                    }`}
                  >
                    <Globe className="h-3 w-3" />
                    {iface.nat_active ? "NAT Active" : "NAT Pending"}
                  </span>
                )}
              </div>
              <div className="mt-0.5 text-[11px] text-muted">
                Last updated: {formatDateTime(iface?.updated_at ?? null)}
              </div>
            </div>
          </div>

          {iface?.public_key && (
            <div className="text-right">
              <div className="text-[10px] uppercase tracking-wider text-muted">
                Server Public Key
              </div>
              <div className="font-mono text-xs text-secondary">{iface.public_key}</div>
            </div>
          )}
        </div>

        <form onSubmit={handleSaveSettings} className="space-y-5 p-5">
          <div className="grid gap-4 md:grid-cols-2">
            <div>
              <label
                htmlFor="iface-address-cidr"
                className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
              >
                Tunnel Address CIDR
              </label>
              <input
                id="iface-address-cidr"
                type="text"
                value={addressCidr}
                onChange={(e) => setAddressCidr(e.target.value)}
                placeholder="10.88.0.1/24"
                className="w-full rounded-lg border border-subtle bg-input px-3 py-2 font-mono text-sm text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
              />
            </div>

            <div>
              <label
                htmlFor="iface-listen-port"
                className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
              >
                Listen Port (UDP)
              </label>
              <input
                id="iface-listen-port"
                type="number"
                min={1}
                max={65535}
                value={listenPort}
                onChange={(e) => setListenPort(e.target.value)}
                placeholder="51820"
                className="w-full rounded-lg border border-subtle bg-input px-3 py-2 font-mono text-sm text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
              />
            </div>

            <div>
              <label
                htmlFor="iface-endpoint"
                className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
              >
                Public Endpoint (IP or Hostname)
              </label>
              <input
                id="iface-endpoint"
                type="text"
                value={endpoint}
                onChange={(e) => setEndpoint(e.target.value)}
                placeholder="47.122.104.92 or vpn.example.com"
                className="w-full rounded-lg border border-subtle bg-input px-3 py-2 font-mono text-sm text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
              />
            </div>

            <div>
              <label
                htmlFor="iface-dns"
                className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
              >
                Client DNS Servers
              </label>
              <input
                id="iface-dns"
                type="text"
                value={dns}
                onChange={(e) => setDns(e.target.value)}
                placeholder="1.1.1.1, 8.8.8.8"
                className="w-full rounded-lg border border-subtle bg-input px-3 py-2 font-mono text-sm text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
              />
            </div>

            <div>
              <label
                htmlFor="iface-mtu"
                className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
              >
                MTU
              </label>
              <input
                id="iface-mtu"
                type="number"
                min={1280}
                max={9000}
                value={mtu}
                onChange={(e) => setMtu(e.target.value)}
                placeholder="1420"
                className="w-full rounded-lg border border-subtle bg-input px-3 py-2 font-mono text-sm text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
              />
            </div>

            <div className="flex items-center justify-between rounded-lg border border-subtle bg-surface-subtle px-4 py-3">
              <div className="pr-4">
                <div className="flex items-center gap-2 text-xs font-semibold text-primary">
                  <Shield className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                  nftables Client Isolation
                </div>
                <p className="mt-0.5 text-[11px] text-secondary">
                  Drop peer-to-peer lateral traffic inside wg0 unless whitelisted.
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={nftIsolateClients}
                onClick={() => setNftIsolateClients((v) => !v)}
                className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors ${
                  nftIsolateClients ? "bg-emerald-600" : "bg-strong"
                }`}
              >
                <span
                  className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow transition ${
                    nftIsolateClients ? "translate-x-5" : "translate-x-0"
                  }`}
                />
              </button>
            </div>
          </div>

          {/* Routing & Outbound NAT Section */}
          <div className="space-y-4 rounded-xl border border-subtle bg-surface-subtle/50 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-primary">
                <Route className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
                <span>Routing &amp; Outbound NAT (Masquerade)</span>
              </div>
              <span className="font-mono text-[11px] text-muted">
                ip_forward={iface?.ip_forward_enabled ? "1" : "0"} ·{" "}
                {(iface?.active_routed_subnets ?? []).length} advertised{" "}
                {(iface?.active_routed_subnets ?? []).length === 1 ? "subnet" : "subnets"}
              </span>
            </div>

            <div className="grid gap-4 md:grid-cols-3">
              <div className="flex items-center justify-between rounded-lg border border-subtle bg-surface px-4 py-3">
                <div className="pr-3">
                  <div className="text-xs font-semibold text-primary">IPv4 Forwarding</div>
                  <p className="mt-0.5 text-[11px] text-secondary">
                    Kernel <span className="font-mono">net.ipv4.ip_forward</span>
                  </p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={enableIpForward || natEnabled}
                  disabled={natEnabled}
                  title={
                    natEnabled
                      ? "Required when Outbound NAT is enabled"
                      : "Toggle Linux IPv4 forwarding"
                  }
                  onClick={() => setEnableIpForward((v) => !v)}
                  className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors disabled:opacity-60 ${
                    enableIpForward || natEnabled ? "bg-emerald-600" : "bg-strong"
                  }`}
                >
                  <span
                    className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow transition ${
                      enableIpForward || natEnabled ? "translate-x-5" : "translate-x-0"
                    }`}
                  />
                </button>
              </div>

              <div className="flex items-center justify-between rounded-lg border border-subtle bg-surface px-4 py-3">
                <div className="pr-3">
                  <div className="text-xs font-semibold text-primary">Outbound NAT</div>
                  <p className="mt-0.5 text-[11px] text-secondary">
                    Masquerade wg0 internet egress
                  </p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={natEnabled}
                  onClick={() => {
                    const next = !natEnabled;
                    setNatEnabled(next);
                    if (next) setEnableIpForward(true);
                  }}
                  className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors ${
                    natEnabled ? "bg-emerald-600" : "bg-strong"
                  }`}
                >
                  <span
                    className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow transition ${
                      natEnabled ? "translate-x-5" : "translate-x-0"
                    }`}
                  />
                </button>
              </div>

              <div>
                <label
                  htmlFor="iface-egress"
                  className="mb-1.5 block text-[11px] font-medium uppercase tracking-wider text-secondary"
                >
                  Egress Interface
                </label>
                <SelectDropdown
                  id="iface-egress"
                  value={natEgressInterface}
                  onChange={setNatEgressInterface}
                  options={egressOptions}
                  disabled={!natEnabled}
                />
              </div>
            </div>

            {(iface?.active_routed_subnets ?? []).length > 0 && (
              <div className="flex flex-wrap items-center gap-2 border-t border-subtle pt-3">
                <span className="text-[11px] font-medium text-secondary">
                  Active Kernel Subnet Routes:
                </span>
                {(iface?.active_routed_subnets ?? []).map((cidr) => (
                  <span
                    key={cidr}
                    className="rounded border border-subtle bg-surface px-2 py-0.5 font-mono text-[11px] text-primary"
                  >
                    {cidr} → wg0
                  </span>
                ))}
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-subtle bg-surface-subtle/60 p-4">
            <label className="flex cursor-pointer items-start gap-2.5 text-xs">
              <input
                type="checkbox"
                checked={regenerateServerKey}
                onChange={(e) => setRegenerateServerKey(e.target.checked)}
                className="mt-0.5 h-4 w-4 rounded border-strong bg-input accent-amber-500"
              />
              <div>
                <span className="font-medium text-primary">
                  Regenerate server X25519 keypair on Rebuild
                </span>
                <p className="mt-0.5 text-[11px] text-amber-700 dark:text-amber-400/90">
                  Warning: Existing peer configs carry the old server public key and will require
                  re-provisioning if regenerated.
                </p>
              </div>
            </label>

            <div className="flex flex-wrap items-center gap-3">
              {iface?.configured && (
                <button
                  type="submit"
                  disabled={savingSettings || rebuilding}
                  className="inline-flex items-center gap-2 rounded-lg border border-subtle bg-surface px-4 py-2 text-xs font-semibold text-primary transition hover:border-strong hover:bg-surface-hover disabled:opacity-50"
                >
                  <Save className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                  {savingSettings ? "Saving..." : "Save Quick Settings"}
                </button>
              )}

              <button
                type="button"
                onClick={() => void handleRebuild()}
                disabled={rebuilding || savingSettings}
                className="inline-flex items-center gap-2 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500 disabled:opacity-50"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${rebuilding ? "animate-spin" : ""}`} />
                {rebuilding
                  ? "Rebuilding wg0..."
                  : iface?.configured
                    ? "Rebuild wg0 Interface"
                    : "Initialize & Bring Up wg0"}
              </button>
            </div>
          </div>
        </form>
      </div>

      {/* Change Admin Password */}
      <div className="rounded-xl border border-subtle bg-surface shadow-xs dark:shadow-none">
        <div className="flex items-center gap-2.5 border-b border-subtle px-5 py-4">
          <KeyRound className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
          <div>
            <h2 className="text-sm font-semibold text-primary">Change Admin Password</h2>
            <p className="text-[11px] text-secondary">
              Updates Argon2id credentials and revokes all other sessions.
            </p>
          </div>
        </div>

        <form onSubmit={handleChangePassword} className="space-y-4 p-5">
          {pwError && (
            <div className="flex items-center gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-700 dark:text-rose-200">
              <AlertTriangle className="h-4 w-4 shrink-0 text-rose-500 dark:text-rose-400" />
              <span>{pwError}</span>
            </div>
          )}
          {pwSuccess && (
            <div className="flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2.5 text-xs text-emerald-700 dark:text-emerald-200">
              <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
              <span>{pwSuccess}</span>
            </div>
          )}

          <div className="grid gap-4 md:grid-cols-3">
            <div>
              <label
                htmlFor="pw-current"
                className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
              >
                Current Password
              </label>
              <input
                id="pw-current"
                type="password"
                autoComplete="current-password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                className="w-full rounded-lg border border-subtle bg-input px-3 py-2 text-sm text-primary focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
              />
            </div>

            <div>
              <label
                htmlFor="pw-new"
                className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
              >
                New Password
              </label>
              <input
                id="pw-new"
                type="password"
                autoComplete="new-password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder="Min 8 characters"
                className="w-full rounded-lg border border-subtle bg-input px-3 py-2 text-sm text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
              />
            </div>

            <div>
              <label
                htmlFor="pw-confirm"
                className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
              >
                Confirm New Password
              </label>
              <input
                id="pw-confirm"
                type="password"
                autoComplete="new-password"
                value={confirmNewPassword}
                onChange={(e) => setConfirmNewPassword(e.target.value)}
                className="w-full rounded-lg border border-subtle bg-input px-3 py-2 text-sm text-primary focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
              />
            </div>
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={pwSubmitting}
              className="inline-flex items-center gap-2 rounded-lg border border-subtle bg-surface px-4 py-2 text-xs font-semibold text-primary transition hover:border-strong hover:bg-surface-hover disabled:opacity-50"
            >
              {pwSubmitting ? "Updating..." : "Update Password"}
            </button>
          </div>
        </form>
      </div>

      {/* Two-Factor Authentication (TOTP) */}
      <div className="rounded-xl border border-subtle bg-surface p-6 shadow-xs dark:shadow-none">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-subtle pb-4">
          <div className="flex items-center gap-3">
            <div className="rounded-lg border border-subtle bg-surface-subtle p-2 text-emerald-600 dark:text-emerald-400">
              <Smartphone className="h-4 w-4" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h2 className="text-base font-semibold text-primary">
                  Two-Factor Authentication (TOTP)
                </h2>
                <span
                  className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-medium ${
                    totpEnabled
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                      : "border-strong bg-surface-subtle text-secondary"
                  }`}
                >
                  {totpEnabled ? "Enabled" : "Not Enabled"}
                </span>
              </div>
              <p className="mt-0.5 text-xs text-secondary">
                Protect admin sign-in with an RFC 6238 authenticator app and single-use recovery
                codes.
              </p>
            </div>
          </div>

          {!totpEnabled && !totpSetupData && (
            <button
              type="button"
              disabled={totpSubmitting}
              onClick={() => void handleStartTotpSetup()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500 disabled:opacity-50"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              {totpSubmitting ? "Preparing..." : "Enable 2FA"}
            </button>
          )}
        </div>

        <div className="mt-5 space-y-4">
          {totpError && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-700 dark:text-rose-200">
              {totpError}
            </div>
          )}
          {totpNotice && (
            <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2.5 text-xs text-emerald-700 dark:text-emerald-200">
              {totpNotice}
            </div>
          )}

          {totpRecoveryCodes && (
            <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-xs font-bold uppercase tracking-wider text-amber-800 dark:text-amber-300">
                    One-Time Recovery Codes
                  </h3>
                  <p className="mt-0.5 text-xs text-amber-900 dark:text-amber-100">
                    Store these safely. Each code works once if you lose access to your
                    authenticator.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => void handleCopyRecoveryCodes()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-strong bg-surface px-3 py-1.5 text-xs font-medium text-primary hover:bg-surface-hover"
                >
                  {copiedRecovery ? (
                    <Check className="h-3.5 w-3.5 text-emerald-500" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  {copiedRecovery ? "Copied" : "Copy All"}
                </button>
              </div>
              <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
                {totpRecoveryCodes.map((code) => (
                  <div
                    key={code}
                    className="rounded-lg border border-subtle bg-surface px-2.5 py-1.5 text-center font-mono text-xs font-semibold text-primary"
                  >
                    {code}
                  </div>
                ))}
              </div>
            </div>
          )}

          {!totpEnabled && totpSetupData && (
            <form
              onSubmit={handleEnableTotp}
              className="grid gap-5 rounded-xl border border-subtle bg-surface-subtle p-4 md:grid-cols-[200px_1fr]"
            >
              <div className="flex flex-col items-center justify-center rounded-lg border border-subtle bg-surface p-3">
                {totpSetupData.qrDataUrl ? (
                  <div className="rounded bg-white p-1.5">
                    <img
                      src={totpSetupData.qrDataUrl}
                      alt="TOTP QR code"
                      className="h-[168px] w-[168px]"
                    />
                  </div>
                ) : (
                  <span className="text-xs text-muted">QR unavailable</span>
                )}
              </div>

              <div className="space-y-3">
                <div>
                  <div className="text-xs font-medium text-secondary">
                    1. Scan the QR code with Google Authenticator, 1Password, or Bitwarden, or enter
                    this secret manually:
                  </div>
                  <div className="mt-1.5 break-all rounded-lg border border-subtle bg-input px-3 py-2 font-mono text-xs font-semibold text-primary">
                    {totpSetupData.secret}
                  </div>
                </div>

                <div>
                  <label
                    htmlFor="totp-verify-code"
                    className="mb-1.5 block text-xs font-medium text-secondary"
                  >
                    2. Enter the 6-digit verification code to activate:
                  </label>
                  <div className="flex flex-wrap items-center gap-2">
                    <input
                      id="totp-verify-code"
                      type="text"
                      inputMode="numeric"
                      value={totpVerifyCode}
                      onChange={(e) => setTotpVerifyCode(e.target.value)}
                      placeholder="123456"
                      className="w-44 rounded-lg border border-subtle bg-input px-3 py-2 font-mono text-sm text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none"
                    />
                    <button
                      type="submit"
                      disabled={totpSubmitting}
                      className="rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                    >
                      {totpSubmitting ? "Activating..." : "Verify & Enable"}
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setTotpSetupData(null);
                        setTotpError(null);
                      }}
                      className="rounded-lg border border-subtle bg-surface px-3 py-2 text-xs font-medium text-secondary hover:text-primary"
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              </div>
            </form>
          )}

          {totpEnabled && (
            <form
              onSubmit={handleDisableTotp}
              className="space-y-3 rounded-xl border border-subtle bg-surface-subtle p-4"
            >
              <div className="text-xs font-medium text-primary">
                Disable Two-Factor Authentication
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <input
                  type="password"
                  value={disableTotpPassword}
                  onChange={(e) => setDisableTotpPassword(e.target.value)}
                  placeholder="Current admin password"
                  className="w-full rounded-lg border border-subtle bg-input px-3 py-2 text-xs text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none"
                />
                <input
                  type="text"
                  value={disableTotpCode}
                  onChange={(e) => setDisableTotpCode(e.target.value)}
                  placeholder="6-digit TOTP or recovery code"
                  className="w-full rounded-lg border border-subtle bg-input px-3 py-2 font-mono text-xs text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none"
                />
              </div>
              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={totpSubmitting}
                  className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-xs font-semibold text-rose-700 transition hover:bg-rose-500/20 disabled:opacity-50 dark:text-rose-300"
                >
                  {totpSubmitting ? "Disabling..." : "Disable 2FA"}
                </button>
              </div>
            </form>
          )}
        </div>
      </div>

      {/* Redacted wg0.conf Preview Modal */}
      {previewOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm dark:bg-black/80">
          <div className="flex max-h-[85vh] w-full max-w-2xl flex-col overflow-hidden rounded-xl border border-strong bg-surface shadow-2xl">
            <div className="flex items-center justify-between border-b border-subtle px-5 py-4">
              <div className="flex items-center gap-2.5">
                <FileCode2 className="h-5 w-5 text-muted" />
                <div>
                  <h3 className="text-sm font-semibold text-primary">
                    Redacted Server Configuration
                  </h3>
                  <p className="font-mono text-[11px] text-secondary">
                    /etc/wireguard/wg0.conf (server private key redacted)
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-2">
                {previewContent && (
                  <button
                    type="button"
                    onClick={() => void handleCopyPreview()}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-subtle bg-surface px-3 py-1.5 text-xs font-medium text-secondary hover:border-strong hover:bg-surface-hover hover:text-primary"
                  >
                    {copiedPreview ? (
                      <>
                        <Check className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5" />
                        Copy
                      </>
                    )}
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setPreviewOpen(false)}
                  aria-label="Close config preview"
                  className="rounded-lg p-1.5 text-muted hover:bg-surface-hover hover:text-primary"
                >
                  <X className="h-5 w-5" />
                </button>
              </div>
            </div>

            <div className="overflow-y-auto p-5">
              {previewLoading && (
                <div className="py-10 text-center text-xs text-secondary">
                  Loading redacted wg0.conf...
                </div>
              )}
              {previewError && (
                <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-700 dark:text-rose-200">
                  {previewError}
                </div>
              )}
              {previewContent && (
                <pre className="overflow-x-auto rounded-xl border border-subtle bg-surface-subtle p-4 font-mono text-xs leading-relaxed text-primary">
                  {previewContent}
                </pre>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
