import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Edit3,
  KeyRound,
  Plus,
  RefreshCw,
  RotateCw,
  Search,
  Trash2,
  X,
} from "lucide-react";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { ApiError, api } from "../api/client.ts";
import type {
  PeerProvisionResponse,
  PeerStatusFilter,
  PeerWithRuntime,
  UpdatePeerRequest,
} from "../api/types.ts";
import { formatBytes, formatRelativeTime, truncateKey } from "../utils/format.ts";
import { ProvisioningModal } from "./ProvisioningModal.tsx";
import { SelectDropdown, type SelectOption } from "./SelectDropdown.tsx";
import { PeerExpiryBadge, PeerStatusBadge } from "./StatusBadges.tsx";

interface PeersPageProps {
  interfaceConfigured: boolean;
  onNavigateToInterface: () => void;
  onViewFlows: (peer: PeerWithRuntime) => void;
}

type ExpiryPreset = "never" | "24h" | "7d" | "30d" | "custom";

const EXPIRY_OPTIONS: SelectOption[] = [
  { value: "never", label: "Never", sublabel: "No expiration" },
  { value: "24h", label: "24 hours", sublabel: "1 day TTL" },
  { value: "7d", label: "7 days", sublabel: "1 week TTL" },
  { value: "30d", label: "30 days", sublabel: "1 month TTL" },
  { value: "custom", label: "Custom datetime", sublabel: "Pick local date & time" },
];

function toLocalDatetimeInputValue(isoString: string | null): string {
  if (!isoString) return "";
  const d = new Date(isoString);
  if (Number.isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function resolveExpiryValue(
  preset: ExpiryPreset,
  customValue: string,
): { valid: boolean; expiresAt: string | null; error?: string } {
  if (preset === "never") {
    return { valid: true, expiresAt: null };
  }
  const now = Date.now();
  if (preset === "24h") {
    return { valid: true, expiresAt: new Date(now + 24 * 60 * 60 * 1000).toISOString() };
  }
  if (preset === "7d") {
    return { valid: true, expiresAt: new Date(now + 7 * 24 * 60 * 60 * 1000).toISOString() };
  }
  if (preset === "30d") {
    return { valid: true, expiresAt: new Date(now + 30 * 24 * 60 * 60 * 1000).toISOString() };
  }
  if (!customValue.trim()) {
    return {
      valid: false,
      expiresAt: null,
      error: "Please choose a custom expiration date & time.",
    };
  }
  const parsed = Date.parse(customValue);
  if (Number.isNaN(parsed)) {
    return { valid: false, expiresAt: null, error: "Invalid custom expiration date & time." };
  }
  if (parsed <= now) {
    return {
      valid: false,
      expiresAt: null,
      error: "Expiration timestamp must be in the future.",
    };
  }
  return { valid: true, expiresAt: new Date(parsed).toISOString() };
}

const STATUS_TABS: { value: PeerStatusFilter; label: string }[] = [
  { value: "all", label: "All" },
  { value: "online", label: "Online" },
  { value: "offline", label: "Offline" },
  { value: "disabled", label: "Disabled" },
  { value: "expired", label: "Expired" },
];

export function PeersPage({
  interfaceConfigured,
  onNavigateToInterface,
  onViewFlows,
}: PeersPageProps) {
  const [peers, setPeers] = useState<PeerWithRuntime[]>([]);
  const [searchQuery, setSearchQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<PeerStatusFilter>("all");
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [togglingId, setTogglingId] = useState<string | null>(null);

  // Modal states
  const [createOpen, setCreateOpen] = useState(false);
  const [editingPeer, setEditingPeer] = useState<PeerWithRuntime | null>(null);
  const [rotatingPeer, setRotatingPeer] = useState<PeerWithRuntime | null>(null);
  const [deletingPeer, setDeletingPeer] = useState<PeerWithRuntime | null>(null);
  const [provisioningResult, setProvisioningResult] = useState<{
    title: string;
    data: PeerProvisionResponse;
  } | null>(null);

  const loadPeers = useCallback(
    async (isManual = false) => {
      if (isManual) {
        setRefreshing(true);
      }
      try {
        const res = await api.listPeers(searchQuery, statusFilter);
        setPeers(res.items);
        setError(null);
      } catch (err) {
        if (err instanceof ApiError) {
          setError(`${err.message} (${err.code})`);
        } else {
          setError("Failed to fetch peers.");
        }
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [searchQuery, statusFilter],
  );

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadPeers(false);
    }, 150);
    return () => clearTimeout(timer);
  }, [loadPeers]);

  useEffect(() => {
    const interval = setInterval(() => {
      void loadPeers(false);
    }, 15000);
    return () => clearInterval(interval);
  }, [loadPeers]);

  async function handleToggleEnabled(peer: PeerWithRuntime) {
    setTogglingId(peer.id);
    setError(null);
    try {
      const updated = await api.updatePeer(peer.id, {
        enabled: !peer.enabled,
      });
      setPeers((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      if (statusFilter !== "all") {
        void loadPeers(false);
      }
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.message} (${err.code})`);
      } else {
        setError("Failed to toggle peer state.");
      }
    } finally {
      setTogglingId(null);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-primary">Peers</h1>
          <p className="mt-0.5 text-[13px] text-secondary">
            Provision client configurations, inspect live handshakes, and rotate X25519 keys.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={() => void loadPeers(true)}
            disabled={refreshing}
            className="inline-flex items-center gap-1.5 rounded-lg border border-subtle bg-surface px-3 py-2 text-xs font-medium text-secondary shadow-xs transition hover:border-strong hover:bg-surface-hover hover:text-primary disabled:opacity-50 dark:shadow-none"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
            Refresh
          </button>

          <button
            type="button"
            onClick={() => setCreateOpen(true)}
            disabled={!interfaceConfigured}
            title={interfaceConfigured ? "Provision a new WireGuard peer" : "Configure wg0 first"}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white shadow-xs transition hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <Plus className="h-4 w-4" />
            Add Peer
          </button>
        </div>
      </div>

      {!interfaceConfigured && (
        <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-amber-500/30 bg-amber-500/10 p-4">
          <div className="flex items-center gap-3 text-xs text-amber-800 dark:text-amber-200">
            <AlertTriangle className="h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
            <span>
              Interface <span className="font-mono font-semibold">wg0</span> must be initialized
              before adding peers.
            </span>
          </div>
          <button
            type="button"
            onClick={onNavigateToInterface}
            className="inline-flex items-center gap-1.5 rounded-lg bg-amber-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 transition hover:bg-amber-400"
          >
            Configure wg0
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {error && (
        <div className="flex items-center gap-2.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-700 dark:text-rose-200">
          <AlertTriangle className="h-4 w-4 shrink-0 text-rose-500 dark:text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {/* Search + Status Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-subtle bg-surface p-3 shadow-xs dark:shadow-none">
        <div className="relative min-w-[240px] max-w-md flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search alias, tunnel IP, or remark..."
            className="w-full rounded-lg border border-subtle bg-input py-2 pl-9 pr-3 text-xs text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
          />
        </div>

        <div className="flex items-center gap-1 rounded-lg border border-subtle bg-surface-subtle p-1">
          {STATUS_TABS.map((tab) => {
            const active = statusFilter === tab.value;
            return (
              <button
                key={tab.value}
                type="button"
                onClick={() => setStatusFilter(tab.value)}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition ${
                  active
                    ? "bg-surface text-primary shadow-xs ring-1 ring-subtle"
                    : "text-muted hover:text-primary"
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </div>
      </div>

      {/* Peers List */}
      {loading ? (
        <div className="flex h-48 items-center justify-center rounded-xl border border-subtle bg-surface text-xs text-secondary">
          Loading peers...
        </div>
      ) : peers.length === 0 ? (
        <div className="rounded-xl border border-dashed border-subtle bg-surface px-6 py-12 text-center">
          <p className="text-sm font-medium text-primary">No peers found</p>
          <p className="mt-1 text-xs text-muted">
            {searchQuery || statusFilter !== "all"
              ? "Try clearing your search filter or status tab."
              : "Create your first WireGuard peer to generate a one-time config and QR code."}
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {peers.map((peer) => (
            <div
              key={peer.id}
              className="rounded-xl border border-subtle bg-surface p-5 shadow-xs transition hover:border-strong dark:shadow-none"
            >
              <div className="flex flex-wrap items-start justify-between gap-4">
                {/* Primary Identity: Alias + Tunnel IP + High-Signal Status */}
                <div className="min-w-0 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="text-[15px] font-semibold tracking-tight text-primary">
                      {peer.alias}
                    </span>
                    <span className="rounded-md border border-subtle bg-surface-subtle px-2 py-0.5 font-mono text-xs font-medium text-primary">
                      {peer.tunnel_ip}
                    </span>
                    <PeerStatusBadge peer={peer} />
                    <PeerExpiryBadge peer={peer} />
                  </div>

                  {peer.remark && <p className="text-xs text-secondary">{peer.remark}</p>}

                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 pt-0.5 font-mono text-[11px] text-muted">
                    <span title={peer.public_key}>pub: {truncateKey(peer.public_key, 8)}</span>
                    <span>·</span>
                    <span>allowed: {peer.client_allowed_ips}</span>
                    <span>·</span>
                    <span>keepalive: {peer.persistent_keepalive}s</span>
                    <span>·</span>
                    <span className="inline-flex items-center gap-1">
                      <KeyRound className="h-3 w-3" />
                      {peer.has_preshared_key ? "PSK" : "no-psk"}
                    </span>
                  </div>
                </div>

                {/* Controls: Enabled Switch + Calm Unified Action Buttons */}
                <div className="flex flex-wrap items-center gap-2">
                  <div className="mr-1 flex items-center gap-2 rounded-lg border border-subtle bg-surface-subtle px-2.5 py-1.5">
                    <span className="text-[11px] font-medium text-secondary">
                      {peer.enabled ? "Enabled" : "Disabled"}
                    </span>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={peer.enabled}
                      aria-label={`Toggle ${peer.alias}`}
                      disabled={togglingId === peer.id}
                      onClick={() => void handleToggleEnabled(peer)}
                      className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors disabled:opacity-50 ${
                        peer.enabled ? "bg-emerald-600" : "bg-strong"
                      }`}
                    >
                      <span
                        className={`pointer-events-none inline-block h-4 w-4 transform rounded-full bg-white shadow transition ${
                          peer.enabled ? "translate-x-4" : "translate-x-0"
                        }`}
                      />
                    </button>
                  </div>

                  <button
                    type="button"
                    onClick={() => onViewFlows(peer)}
                    title={`View traffic flows for ${peer.alias}`}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-subtle bg-surface px-2.5 py-1.5 text-xs font-medium text-secondary transition hover:border-strong hover:bg-surface-hover hover:text-primary"
                  >
                    <Activity className="h-3.5 w-3.5" />
                    Flows
                  </button>

                  <button
                    type="button"
                    onClick={() => setEditingPeer(peer)}
                    title="Edit peer"
                    className="inline-flex items-center gap-1.5 rounded-lg border border-subtle bg-surface px-2.5 py-1.5 text-xs font-medium text-secondary transition hover:border-strong hover:bg-surface-hover hover:text-primary"
                  >
                    <Edit3 className="h-3.5 w-3.5" />
                    Edit
                  </button>

                  <button
                    type="button"
                    onClick={() => setRotatingPeer(peer)}
                    title="Rotate X25519 keys"
                    className="inline-flex items-center gap-1.5 rounded-lg border border-subtle bg-surface px-2.5 py-1.5 text-xs font-medium text-secondary transition hover:border-strong hover:bg-surface-hover hover:text-primary"
                  >
                    <RotateCw className="h-3.5 w-3.5" />
                    Rotate Keys
                  </button>

                  <button
                    type="button"
                    onClick={() => setDeletingPeer(peer)}
                    title="Delete peer"
                    aria-label={`Delete ${peer.alias}`}
                    className="inline-flex items-center gap-1 rounded-lg border border-subtle bg-surface px-2.5 py-1.5 text-xs font-medium text-muted transition hover:border-rose-500/40 hover:bg-rose-500/10 hover:text-rose-600 dark:hover:text-rose-400"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>

              {/* Recessed Telemetry Strip */}
              <div className="mt-4 grid grid-cols-2 gap-3 rounded-lg border border-subtle/80 bg-surface-subtle/60 px-4 py-3 text-xs sm:grid-cols-4">
                <div>
                  <span className="block text-[10px] font-medium uppercase tracking-wider text-muted">
                    Last Handshake
                  </span>
                  <span className="mt-0.5 block font-mono text-primary">
                    {formatRelativeTime(peer.runtime.last_handshake_at)}
                  </span>
                </div>
                <div>
                  <span className="block text-[10px] font-medium uppercase tracking-wider text-muted">
                    Live Endpoint
                  </span>
                  <span className="mt-0.5 block truncate font-mono text-primary">
                    {peer.runtime.endpoint ?? "—"}
                  </span>
                </div>
                <div>
                  <span className="block text-[10px] font-medium uppercase tracking-wider text-muted">
                    Lifetime RX
                  </span>
                  <span className="mt-0.5 block font-mono font-medium text-primary">
                    <span className="mr-1 text-emerald-600 dark:text-emerald-400">↓</span>
                    {formatBytes(peer.lifetime_rx_bytes)}
                  </span>
                  <span className="block font-mono text-[10px] text-muted">
                    Session: {formatBytes(peer.runtime.rx_bytes)}
                  </span>
                </div>
                <div>
                  <span className="block text-[10px] font-medium uppercase tracking-wider text-muted">
                    Lifetime TX
                  </span>
                  <span className="mt-0.5 block font-mono font-medium text-primary">
                    <span className="mr-1 text-sky-600 dark:text-sky-400">↑</span>
                    {formatBytes(peer.lifetime_tx_bytes)}
                  </span>
                  <span className="block font-mono text-[10px] text-muted">
                    Session: {formatBytes(peer.runtime.tx_bytes)}
                  </span>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      {createOpen && (
        <CreatePeerModal
          onClose={() => setCreateOpen(false)}
          onCreated={(res) => {
            setCreateOpen(false);
            setProvisioningResult({
              title: "Peer Created — One-Time Provisioning",
              data: res,
            });
            void loadPeers(false);
          }}
        />
      )}

      {editingPeer && (
        <EditPeerModal
          peer={editingPeer}
          onClose={() => setEditingPeer(null)}
          onUpdated={(updated) => {
            setEditingPeer(null);
            setPeers((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
          }}
        />
      )}

      {rotatingPeer && (
        <RotateKeysModal
          peer={rotatingPeer}
          onClose={() => setRotatingPeer(null)}
          onRotated={(res) => {
            setRotatingPeer(null);
            setProvisioningResult({
              title: "Keys Rotated — New One-Time Config",
              data: res,
            });
            void loadPeers(false);
          }}
        />
      )}

      {deletingPeer && (
        <DeletePeerModal
          peer={deletingPeer}
          onClose={() => setDeletingPeer(null)}
          onDeleted={(deletedId) => {
            setDeletingPeer(null);
            setPeers((prev) => prev.filter((item) => item.id !== deletedId));
          }}
        />
      )}

      {provisioningResult && (
        <ProvisioningModal
          title={provisioningResult.title}
          data={provisioningResult.data}
          onClose={() => setProvisioningResult(null)}
        />
      )}
    </div>
  );
}

function CreatePeerModal({
  onClose,
  onCreated,
}: {
  onClose: () => void;
  onCreated: (res: PeerProvisionResponse) => void;
}) {
  const [alias, setAlias] = useState("");
  const [remark, setRemark] = useState("");
  const [tunnelIp, setTunnelIp] = useState("");
  const [clientAllowedIps, setClientAllowedIps] = useState("");
  const [keepalive, setKeepalive] = useState("25");
  const [enablePsk, setEnablePsk] = useState(true);
  const [expiryPreset, setExpiryPreset] = useState<ExpiryPreset>("never");
  const [customExpiry, setCustomExpiry] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);

    if (!alias.trim()) {
      setError("Peer alias is required.");
      return;
    }
    const parsedKeepalive = Number.parseInt(keepalive, 10);
    if (!Number.isInteger(parsedKeepalive) || parsedKeepalive < 0 || parsedKeepalive > 65535) {
      setError("PersistentKeepalive must be an integer between 0 and 65535.");
      return;
    }

    const expiryResult = resolveExpiryValue(expiryPreset, customExpiry);
    if (!expiryResult.valid) {
      setError(expiryResult.error ?? "Invalid expiration value.");
      return;
    }

    setSubmitting(true);
    try {
      const payload = {
        alias: alias.trim(),
        remark: remark.trim(),
        tunnel_ip: tunnelIp.trim() ? tunnelIp.trim() : null,
        ...(clientAllowedIps.trim() ? { client_allowed_ips: clientAllowedIps.trim() } : {}),
        persistent_keepalive: parsedKeepalive,
        enable_preshared_key: enablePsk,
        expires_at: expiryResult.expiresAt,
      };
      const res = await api.createPeer(payload);
      onCreated(res);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.message} (${err.code})`);
      } else {
        setError("Failed to create peer.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm dark:bg-black/80">
      <div className="w-full max-w-lg overflow-visible rounded-xl border border-strong bg-surface shadow-2xl">
        <div className="flex items-center justify-between border-b border-subtle px-5 py-4">
          <h3 className="text-base font-semibold text-primary">Create WireGuard Peer</h3>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close create peer modal"
            className="rounded-lg p-1 text-muted hover:bg-surface-hover hover:text-primary"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4 p-5">
          {error && (
            <div className="flex items-center gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-700 dark:text-rose-200">
              <AlertTriangle className="h-4 w-4 shrink-0 text-rose-500 dark:text-rose-400" />
              <span>{error}</span>
            </div>
          )}

          <div>
            <label
              htmlFor="create-alias"
              className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
            >
              Alias *
            </label>
            <input
              id="create-alias"
              type="text"
              value={alias}
              onChange={(e) => setAlias(e.target.value)}
              placeholder="alice-macbook"
              className="w-full rounded-lg border border-subtle bg-input px-3 py-2 text-sm text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
            />
          </div>

          <div>
            <label
              htmlFor="create-remark"
              className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
            >
              Remark (Optional)
            </label>
            <input
              id="create-remark"
              type="text"
              value={remark}
              onChange={(e) => setRemark(e.target.value)}
              placeholder="Alice work laptop"
              className="w-full rounded-lg border border-subtle bg-input px-3 py-2 text-sm text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
            />
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="create-tunnel-ip"
                className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
              >
                Tunnel IP Override
              </label>
              <input
                id="create-tunnel-ip"
                type="text"
                value={tunnelIp}
                onChange={(e) => setTunnelIp(e.target.value)}
                placeholder="Auto-allocate /32"
                className="w-full rounded-lg border border-subtle bg-input px-3 py-2 font-mono text-sm text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
              />
            </div>

            <div>
              <label
                htmlFor="create-keepalive"
                className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
              >
                Persistent Keepalive (s)
              </label>
              <input
                id="create-keepalive"
                type="number"
                min={0}
                max={65535}
                value={keepalive}
                onChange={(e) => setKeepalive(e.target.value)}
                className="w-full rounded-lg border border-subtle bg-input px-3 py-2 font-mono text-sm text-primary focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="create-allowed-ips"
              className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
            >
              Client AllowedIPs
            </label>
            <input
              id="create-allowed-ips"
              type="text"
              value={clientAllowedIps}
              onChange={(e) => setClientAllowedIps(e.target.value)}
              placeholder="Leave blank for wg0 subnet (e.g. 0.0.0.0/0 for full tunnel)"
              className="w-full rounded-lg border border-subtle bg-input px-3 py-2 font-mono text-sm text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
            />
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="create-expiry"
                className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
              >
                Expiration
              </label>
              <SelectDropdown
                id="create-expiry"
                value={expiryPreset}
                onChange={(val) => setExpiryPreset(val as ExpiryPreset)}
                options={EXPIRY_OPTIONS}
              />
            </div>

            {expiryPreset === "custom" && (
              <div>
                <label
                  htmlFor="create-custom-expiry"
                  className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
                >
                  Expires At (Local)
                </label>
                <input
                  id="create-custom-expiry"
                  type="datetime-local"
                  value={customExpiry}
                  onChange={(e) => setCustomExpiry(e.target.value)}
                  className="w-full rounded-lg border border-subtle bg-input px-3 py-2 font-mono text-xs text-primary focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
                />
              </div>
            )}
          </div>

          <div className="flex items-center justify-between rounded-lg border border-subtle bg-surface-subtle px-4 py-3">
            <div>
              <div className="flex items-center gap-2 text-xs font-semibold text-primary">
                <KeyRound className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                Enable Preshared Key (PSK)
              </div>
              <p className="mt-0.5 text-[11px] text-secondary">
                Adds post-quantum symmetric PSK layer to this peer tunnel.
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={enablePsk}
              onClick={() => setEnablePsk((v) => !v)}
              className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors ${
                enablePsk ? "bg-emerald-600" : "bg-strong"
              }`}
            >
              <span
                className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow transition ${
                  enablePsk ? "translate-x-5" : "translate-x-0"
                }`}
              />
            </button>
          </div>

          <div className="flex justify-end gap-2.5 border-t border-subtle pt-4">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-subtle bg-surface px-4 py-2 text-xs font-medium text-secondary hover:border-strong hover:bg-surface-hover hover:text-primary"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              {submitting ? "Provisioning..." : "Create & Generate Keys"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

function EditPeerModal({
  peer,
  onClose,
  onUpdated,
}: {
  peer: PeerWithRuntime;
  onClose: () => void;
  onUpdated: (updated: PeerWithRuntime) => void;
}) {
  const initialCustomExpiry = toLocalDatetimeInputValue(peer.expires_at);
  const [alias, setAlias] = useState(peer.alias);
  const [remark, setRemark] = useState(peer.remark);
  const [clientAllowedIps, setClientAllowedIps] = useState(peer.client_allowed_ips);
  const [keepalive, setKeepalive] = useState(String(peer.persistent_keepalive));
  const [expiryPreset, setExpiryPreset] = useState<ExpiryPreset>(
    peer.expires_at ? "custom" : "never",
  );
  const [customExpiry, setCustomExpiry] = useState(initialCustomExpiry);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (!alias.trim()) {
      setError("Alias is required.");
      return;
    }
    const parsedKeepalive = Number.parseInt(keepalive, 10);
    if (!Number.isInteger(parsedKeepalive) || parsedKeepalive < 0 || parsedKeepalive > 65535) {
      setError("PersistentKeepalive must be an integer between 0 and 65535.");
      return;
    }
    if (!clientAllowedIps.trim()) {
      setError("Client AllowedIPs cannot be empty.");
      return;
    }

    const payload: UpdatePeerRequest = {
      alias: alias.trim(),
      remark: remark.trim(),
      client_allowed_ips: clientAllowedIps.trim(),
      persistent_keepalive: parsedKeepalive,
    };

    const expiryUnchangedCustom =
      peer.expires_at !== null && expiryPreset === "custom" && customExpiry === initialCustomExpiry;

    if (!expiryUnchangedCustom) {
      const expiryResult = resolveExpiryValue(expiryPreset, customExpiry);
      if (!expiryResult.valid) {
        setError(expiryResult.error ?? "Invalid expiration value.");
        return;
      }
      payload.expires_at = expiryResult.expiresAt;
    }

    setSubmitting(true);
    try {
      const updated = await api.updatePeer(peer.id, payload);
      onUpdated(updated);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.message} (${err.code})`);
      } else {
        setError("Failed to update peer.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm dark:bg-black/80">
      <div className="w-full max-w-lg overflow-visible rounded-xl border border-strong bg-surface shadow-2xl">
        <div className="flex items-center justify-between border-b border-subtle px-5 py-4">
          <div>
            <h3 className="text-base font-semibold text-primary">Edit Peer</h3>
            <p className="font-mono text-xs text-secondary">{peer.tunnel_ip}</p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close edit peer modal"
            className="rounded-lg p-1 text-muted hover:bg-surface-hover hover:text-primary"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4 p-5">
          {error && (
            <div className="flex items-center gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-700 dark:text-rose-200">
              <AlertTriangle className="h-4 w-4 shrink-0 text-rose-500 dark:text-rose-400" />
              <span>{error}</span>
            </div>
          )}

          <div>
            <label
              htmlFor="edit-alias"
              className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
            >
              Alias
            </label>
            <input
              id="edit-alias"
              type="text"
              value={alias}
              onChange={(e) => setAlias(e.target.value)}
              className="w-full rounded-lg border border-subtle bg-input px-3 py-2 text-sm text-primary focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
            />
          </div>

          <div>
            <label
              htmlFor="edit-remark"
              className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
            >
              Remark
            </label>
            <input
              id="edit-remark"
              type="text"
              value={remark}
              onChange={(e) => setRemark(e.target.value)}
              className="w-full rounded-lg border border-subtle bg-input px-3 py-2 text-sm text-primary focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
            />
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="edit-allowed-ips"
                className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
              >
                Client AllowedIPs
              </label>
              <input
                id="edit-allowed-ips"
                type="text"
                value={clientAllowedIps}
                onChange={(e) => setClientAllowedIps(e.target.value)}
                className="w-full rounded-lg border border-subtle bg-input px-3 py-2 font-mono text-sm text-primary focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
              />
            </div>

            <div>
              <label
                htmlFor="edit-keepalive"
                className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
              >
                Persistent Keepalive (s)
              </label>
              <input
                id="edit-keepalive"
                type="number"
                min={0}
                max={65535}
                value={keepalive}
                onChange={(e) => setKeepalive(e.target.value)}
                className="w-full rounded-lg border border-subtle bg-input px-3 py-2 font-mono text-sm text-primary focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
              />
            </div>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="edit-expiry"
                className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
              >
                Expiration
              </label>
              <SelectDropdown
                id="edit-expiry"
                value={expiryPreset}
                onChange={(val) => setExpiryPreset(val as ExpiryPreset)}
                options={EXPIRY_OPTIONS}
              />
            </div>

            {expiryPreset === "custom" && (
              <div>
                <label
                  htmlFor="edit-custom-expiry"
                  className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
                >
                  Expires At (Local)
                </label>
                <input
                  id="edit-custom-expiry"
                  type="datetime-local"
                  value={customExpiry}
                  onChange={(e) => setCustomExpiry(e.target.value)}
                  className="w-full rounded-lg border border-subtle bg-input px-3 py-2 font-mono text-xs text-primary focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
                />
              </div>
            )}
          </div>

          <div className="flex justify-end gap-2.5 border-t border-subtle pt-4">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-subtle bg-surface px-4 py-2 text-xs font-medium text-secondary hover:border-strong hover:bg-surface-hover hover:text-primary"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              {submitting ? "Saving..." : "Save Changes"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

function RotateKeysModal({
  peer,
  onClose,
  onRotated,
}: {
  peer: PeerWithRuntime;
  onClose: () => void;
  onRotated: (res: PeerProvisionResponse) => void;
}) {
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleConfirm() {
    setSubmitting(true);
    setError(null);
    try {
      const res = await api.rotatePeerKeys(peer.id);
      onRotated(res);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.message} (${err.code})`);
      } else {
        setError("Failed to rotate peer keys.");
      }
      setSubmitting(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm dark:bg-black/80">
      <div className="w-full max-w-md overflow-hidden rounded-xl border border-strong bg-surface shadow-2xl">
        <div className="border-b border-subtle px-5 py-4">
          <h3 className="text-base font-semibold text-primary">Rotate Peer Keys</h3>
          <p className="mt-0.5 text-xs text-secondary">
            <span className="font-semibold text-primary">{peer.alias}</span> (
            <span className="font-mono text-secondary">{peer.tunnel_ip}</span>)
          </p>
        </div>

        <div className="space-y-4 p-5">
          {error && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-700 dark:text-rose-200">
              {error}
            </div>
          )}
          <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3.5 text-xs text-amber-900 dark:text-amber-100">
            This immediately replaces the peer&apos;s X25519 keypair on wg0. The existing client
            configuration will stop working until updated with the newly generated one-time
            configuration.
          </div>

          <div className="flex justify-end gap-2.5">
            <button
              type="button"
              onClick={onClose}
              disabled={submitting}
              className="rounded-lg border border-subtle bg-surface px-4 py-2 text-xs font-medium text-secondary hover:border-strong hover:bg-surface-hover hover:text-primary"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={() => void handleConfirm()}
              disabled={submitting}
              className="inline-flex items-center gap-1.5 rounded-lg bg-amber-600 px-4 py-2 text-xs font-semibold text-white hover:bg-amber-500 disabled:opacity-50"
            >
              <RotateCw className={`h-3.5 w-3.5 ${submitting ? "animate-spin" : ""}`} />
              {submitting ? "Rotating..." : "Confirm Key Rotation"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

function DeletePeerModal({
  peer,
  onClose,
  onDeleted,
}: {
  peer: PeerWithRuntime;
  onClose: () => void;
  onDeleted: (deletedId: string) => void;
}) {
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleConfirm() {
    setSubmitting(true);
    setError(null);
    try {
      await api.deletePeer(peer.id);
      onDeleted(peer.id);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.message} (${err.code})`);
      } else {
        setError("Failed to delete peer.");
      }
      setSubmitting(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm dark:bg-black/80">
      <div className="w-full max-w-md overflow-hidden rounded-xl border border-strong bg-surface shadow-2xl">
        <div className="border-b border-subtle px-5 py-4">
          <h3 className="text-base font-semibold text-primary">Delete Peer</h3>
          <p className="mt-0.5 text-xs text-secondary">
            <span className="font-semibold text-primary">{peer.alias}</span> (
            <span className="font-mono text-secondary">{peer.tunnel_ip}</span>)
          </p>
        </div>

        <div className="space-y-4 p-5">
          {error && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-700 dark:text-rose-200">
              {error}
            </div>
          )}
          <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3.5 text-xs text-rose-900 dark:text-rose-100">
            This hot-removes the peer from wg0 and permanently deletes its record from SQLite. Its
            tunnel IP <span className="font-mono font-semibold">{peer.tunnel_ip}</span> will become
            available for reuse.
          </div>

          <div className="flex justify-end gap-2.5">
            <button
              type="button"
              onClick={onClose}
              disabled={submitting}
              className="rounded-lg border border-subtle bg-surface px-4 py-2 text-xs font-medium text-secondary hover:border-strong hover:bg-surface-hover hover:text-primary"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={() => void handleConfirm()}
              disabled={submitting}
              className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-4 py-2 text-xs font-semibold text-white hover:bg-rose-500 disabled:opacity-50"
            >
              <Trash2 className="h-3.5 w-3.5" />
              {submitting ? "Deleting..." : "Delete Peer"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
