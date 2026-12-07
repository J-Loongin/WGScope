import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Edit3,
  Gauge,
  KeyRound,
  Plus,
  RefreshCw,
  RotateCw,
  Route,
  Search,
  Tag,
  Trash2,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { ApiError, api } from "../api/client.ts";
import type {
  PeerGroupView,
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

function ipv4NetworkCidr(addressCidr: string | null): string | null {
  if (!addressCidr) return null;
  const [ipPart, prefixPart] = addressCidr.trim().split("/");
  const prefix = Number.parseInt(prefixPart ?? "", 10);
  if (!ipPart || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    return null;
  }
  const octets = ipPart.split(".").map((n) => Number.parseInt(n, 10));
  if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  const addrInt = ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const net = (addrInt & mask) >>> 0;
  return `${(net >>> 24) & 255}.${(net >>> 16) & 255}.${(net >>> 8) & 255}.${net & 255}/${prefix}`;
}

function parseSubnetsInput(raw: string): string[] {
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function formatRateLimit(kbps: number): string {
  if (kbps >= 1000) {
    const mbps = kbps / 1000;
    return `${Number.isInteger(mbps) ? mbps : mbps.toFixed(1)} Mbps`;
  }
  return `${kbps} Kbps`;
}

function bytesToGbInput(bytes: number | null): string {
  if (!bytes || bytes <= 0) return "";
  const gb = bytes / 1024 ** 3;
  return Number.isInteger(gb) ? String(gb) : gb.toFixed(2);
}

function kbpsToMbpsInput(kbps: number | null): string {
  if (!kbps || kbps <= 0) return "";
  const mbps = kbps / 1000;
  return Number.isInteger(mbps) ? String(mbps) : mbps.toFixed(2);
}

function parseQuotaGbToBytes(raw: string): { valid: boolean; value: number; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { valid: true, value: 0 };
  const n = Number(trimmed);
  if (!Number.isFinite(n) || n <= 0) {
    return { valid: false, value: 0, error: "Traffic quota (GB) must be a positive number." };
  }
  const bytes = Math.round(n * 1024 ** 3);
  if (!Number.isSafeInteger(bytes) || bytes <= 0) {
    return { valid: false, value: 0, error: "Traffic quota value is too large." };
  }
  return { valid: true, value: bytes };
}

function parseMbpsToKbps(
  raw: string,
  label: string,
): { valid: boolean; value: number; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { valid: true, value: 0 };
  const n = Number(trimmed);
  if (!Number.isFinite(n) || n <= 0) {
    return { valid: false, value: 0, error: `${label} must be positive or blank for unlimited.` };
  }
  const kbps = Math.round(n * 1000);
  if (kbps < 64 || kbps > 10_000_000) {
    return {
      valid: false,
      value: 0,
      error: `${label} must be between 0.064 Mbps (64 Kbps) and 10000 Mbps.`,
    };
  }
  return { valid: true, value: kbps };
}

function ConfigDriftBadge({
  peer,
  advertisedSubnets,
}: {
  peer: PeerWithRuntime;
  advertisedSubnets: string[];
}) {
  if (advertisedSubnets.length === 0) return null;
  const currentParts = peer.client_allowed_ips
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  if (currentParts.includes("0.0.0.0/0") || currentParts.includes("::/0")) {
    return null;
  }
  const missing = advertisedSubnets.filter(
    (s) => !peer.routed_subnets.includes(s) && !currentParts.includes(s),
  );
  if (missing.length === 0) return null;

  return (
    <span className="group/drift relative inline-flex items-center">
      <span
        tabIndex={0}
        className="inline-flex cursor-help items-center gap-1 rounded-full border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-300"
      >
        <AlertTriangle className="h-3 w-3" />
        Missing {missing.length} {missing.length === 1 ? "subnet" : "subnets"}
      </span>
      <div
        role="tooltip"
        className="pointer-events-none absolute left-0 top-full z-30 mt-1.5 hidden w-64 rounded-lg border border-strong bg-surface px-3 py-2 text-left shadow-lg group-hover/drift:block group-focus-within/drift:block"
      >
        <div className="text-[10px] font-semibold uppercase tracking-wider text-amber-600 dark:text-amber-400">
          Client Config Drift
        </div>
        <p className="mt-1 text-[11px] text-secondary">
          Client AllowedIPs is missing active advertised subnets:
        </p>
        <div className="mt-1 space-y-0.5 font-mono text-[11px] text-primary">
          {missing.map((cidr) => (
            <div key={cidr}>+ {cidr}</div>
          ))}
        </div>
        <p className="mt-1.5 text-[10px] text-muted">
          Use Edit or Rotate Keys to generate an updated config.
        </p>
      </div>
    </span>
  );
}

function AllowedIpsBadge({ value }: { value: string }) {
  const parts = value
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);

  if (parts.length <= 1) {
    return <span title={value}>allowed: {parts[0] ?? "—"}</span>;
  }

  return (
    <span className="group/allowed relative inline-flex items-center">
      <span
        tabIndex={0}
        title={value}
        className="cursor-help underline decoration-dotted underline-offset-2 hover:text-primary focus:text-primary focus:outline-none"
      >
        allowed: {parts[0]} +{parts.length - 1}
      </span>
      <div
        role="tooltip"
        className="pointer-events-none absolute left-0 top-full z-30 mt-1.5 hidden w-max max-w-xs rounded-lg border border-strong bg-surface px-3 py-2 text-left shadow-lg group-hover/allowed:block group-focus-within/allowed:block"
      >
        <div className="mb-1 font-sans text-[10px] font-semibold uppercase tracking-wider text-muted">
          Client AllowedIPs ({parts.length})
        </div>
        <div className="space-y-0.5 font-mono text-[11px] text-primary">
          {parts.map((cidr) => (
            <div key={cidr}>{cidr}</div>
          ))}
        </div>
      </div>
    </span>
  );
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
  const [groups, setGroups] = useState<PeerGroupView[]>([]);
  const [wgSubnetCidr, setWgSubnetCidr] = useState<string | null>(null);
  const [interfaceActiveSubnets, setInterfaceActiveSubnets] = useState<string[]>([]);
  const [searchQuery, setSearchQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<PeerStatusFilter>("all");
  const [groupFilter, setGroupFilter] = useState("all");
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
        const [res, grpRes, ifaceRes] = await Promise.all([
          api.listPeers(searchQuery, statusFilter, groupFilter),
          api.listGroups(),
          interfaceConfigured ? api.getInterface().catch(() => null) : Promise.resolve(null),
        ]);
        setPeers(res.items);
        setGroups(grpRes.items);
        if (ifaceRes?.configured) {
          setWgSubnetCidr(ipv4NetworkCidr(ifaceRes.address_cidr));
          setInterfaceActiveSubnets(ifaceRes.active_routed_subnets ?? []);
        } else {
          setWgSubnetCidr(null);
          setInterfaceActiveSubnets([]);
        }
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
    [searchQuery, statusFilter, groupFilter, interfaceConfigured],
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

  const groupFilterOptions: SelectOption[] = useMemo(
    () => [
      { value: "all", label: "All Groups" },
      ...groups.map((g) => ({
        value: g.id,
        label: g.name,
        sublabel: `${g.member_count} ${g.member_count === 1 ? "peer" : "peers"}`,
      })),
    ],
    [groups],
  );

  // Active advertised subnets across all enabled peers on server (for quick-add & preview)
  const allAdvertisedSubnets = useMemo(() => {
    const set = new Set<string>(interfaceActiveSubnets);
    for (const p of peers) {
      if (!p.enabled) continue;
      for (const s of p.routed_subnets) {
        set.add(s);
      }
    }
    return Array.from(set).sort();
  }, [interfaceActiveSubnets, peers]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-primary">Peers</h1>
          <p className="mt-0.5 text-[13px] text-secondary">
            Provision clients, assign groups &amp; advertised subnets, and rotate X25519 keys.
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

      {/* Search + Group + Status Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-subtle bg-surface p-3 shadow-xs dark:shadow-none">
        <div className="flex flex-1 flex-wrap items-center gap-2.5">
          <div className="relative min-w-[220px] max-w-sm flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search alias, IP, subnet, or group..."
              className="w-full rounded-lg border border-subtle bg-input py-2 pl-9 pr-3 text-xs text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
            />
          </div>

          {groups.length > 0 && (
            <div className="w-48">
              <SelectDropdown
                value={groupFilter}
                onChange={setGroupFilter}
                options={groupFilterOptions}
                placeholder="All Groups"
              />
            </div>
          )}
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
            {searchQuery || statusFilter !== "all" || groupFilter !== "all"
              ? "Try clearing your search filter, group filter, or status tab."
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
              <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
                {/* Primary Identity: Alias + Tunnel IP + High-Signal Status */}
                <div className="min-w-0 flex-1 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="text-[15px] font-semibold tracking-tight text-primary">
                      {peer.alias}
                    </span>
                    <span className="rounded-md border border-subtle bg-surface-subtle px-2 py-0.5 font-mono text-xs font-medium text-primary">
                      {peer.tunnel_ip}
                    </span>
                    <PeerStatusBadge peer={peer} />
                    <PeerExpiryBadge peer={peer} />
                    {peer.quota_exceeded && (
                      <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/35 bg-rose-500/10 px-2 py-0.5 text-[11px] font-medium text-rose-700 dark:text-rose-300">
                        Quota Exceeded
                      </span>
                    )}
                    <ConfigDriftBadge peer={peer} advertisedSubnets={allAdvertisedSubnets} />
                  </div>

                  {peer.remark && <p className="text-xs text-secondary">{peer.remark}</p>}

                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 pt-0.5 font-mono text-[11px] text-muted">
                    <span title={peer.public_key}>pub: {truncateKey(peer.public_key, 8)}</span>
                    <span>·</span>
                    <AllowedIpsBadge value={peer.client_allowed_ips} />
                    <span>·</span>
                    <span>keepalive: {peer.persistent_keepalive}s</span>
                    <span>·</span>
                    <span className="inline-flex items-center gap-1">
                      <KeyRound className="h-3 w-3" />
                      {peer.has_preshared_key ? "PSK" : "no-psk"}
                    </span>
                  </div>

                  {(peer.groups.length > 0 ||
                    peer.routed_subnets.length > 0 ||
                    peer.rate_limit_down_kbps !== null ||
                    peer.rate_limit_up_kbps !== null) && (
                    <div className="flex flex-wrap items-center gap-1.5 pt-1">
                      {peer.groups.map((grp) => (
                        <span
                          key={grp.id}
                          className="inline-flex items-center gap-1 rounded-md border border-subtle bg-surface-subtle px-2 py-0.5 text-[11px] font-medium text-secondary"
                        >
                          <Tag className="h-2.5 w-2.5 text-muted" />
                          {grp.name}
                        </span>
                      ))}
                      {peer.routed_subnets.map((cidr) => (
                        <span
                          key={cidr}
                          className="inline-flex items-center gap-1 rounded-md border border-subtle bg-surface-subtle px-2 py-0.5 font-mono text-[11px] text-primary"
                          title="Advertised subnet routed via this peer"
                        >
                          <Route className="h-2.5 w-2.5 text-emerald-600 dark:text-emerald-400" />
                          {cidr}
                        </span>
                      ))}
                      {(peer.rate_limit_down_kbps !== null || peer.rate_limit_up_kbps !== null) && (
                        <span
                          className="inline-flex items-center gap-1.5 rounded-md border border-subtle bg-surface-subtle px-2 py-0.5 font-mono text-[11px] text-secondary"
                          title="Bandwidth rate limit applied on wg0"
                        >
                          <Gauge className="h-2.5 w-2.5 text-sky-500" />
                          {peer.rate_limit_down_kbps !== null && (
                            <span>↓ {formatRateLimit(peer.rate_limit_down_kbps)}</span>
                          )}
                          {peer.rate_limit_up_kbps !== null && (
                            <span>↑ {formatRateLimit(peer.rate_limit_up_kbps)}</span>
                          )}
                        </span>
                      )}
                    </div>
                  )}
                </div>

                {/* Controls: Enabled Switch + Calm Unified Action Buttons */}
                <div className="flex shrink-0 flex-wrap items-center gap-2 lg:flex-nowrap">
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

              {peer.quota_bytes !== null && peer.quota_bytes > 0 && (
                <div className="mt-2.5 rounded-lg border border-subtle/80 bg-surface-subtle/60 px-4 py-2.5">
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="font-medium uppercase tracking-wider text-muted">
                      Traffic Quota
                    </span>
                    <span className="font-mono text-primary">
                      {formatBytes(peer.quota_used_bytes)} / {formatBytes(peer.quota_bytes)} (
                      {Math.min(100, Math.round((peer.quota_used_bytes / peer.quota_bytes) * 100))}
                      %)
                    </span>
                  </div>
                  <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-surface-hover">
                    <div
                      className={`h-full rounded-full transition-all ${
                        peer.quota_exceeded
                          ? "bg-rose-500"
                          : peer.quota_used_bytes / peer.quota_bytes >= 0.85
                            ? "bg-amber-500"
                            : "bg-emerald-500"
                      }`}
                      style={{
                        width: `${Math.min(100, Math.max(2, (peer.quota_used_bytes / peer.quota_bytes) * 100))}%`,
                      }}
                    />
                  </div>
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      {createOpen && (
        <CreatePeerModal
          groups={groups}
          wgSubnetCidr={wgSubnetCidr}
          advertisedSubnets={allAdvertisedSubnets}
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
          groups={groups}
          wgSubnetCidr={wgSubnetCidr}
          advertisedSubnets={allAdvertisedSubnets}
          onClose={() => setEditingPeer(null)}
          onUpdated={(updated) => {
            setEditingPeer(null);
            setPeers((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
            void loadPeers(false);
          }}
        />
      )}

      {rotatingPeer && (
        <RotateKeysModal
          peer={rotatingPeer}
          advertisedSubnets={allAdvertisedSubnets}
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
            void loadPeers(false);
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

function appendSubnetToAllowedIps(
  current: string,
  cidr: string,
  defaultBaseCidr?: string | null,
): string {
  const parts = current
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  if (parts.length === 0 && defaultBaseCidr && cidr !== "0.0.0.0/0" && defaultBaseCidr !== cidr) {
    parts.push(defaultBaseCidr);
  }
  if (!parts.includes(cidr)) {
    parts.push(cidr);
  }
  return parts.join(", ");
}

function CreatePeerModal({
  groups,
  wgSubnetCidr,
  advertisedSubnets,
  onClose,
  onCreated,
}: {
  groups: PeerGroupView[];
  wgSubnetCidr: string | null;
  advertisedSubnets: string[];
  onClose: () => void;
  onCreated: (res: PeerProvisionResponse) => void;
}) {
  const [alias, setAlias] = useState("");
  const [remark, setRemark] = useState("");
  const [tunnelIp, setTunnelIp] = useState("");
  const [clientAllowedIps, setClientAllowedIps] = useState("");
  const [routedSubnetsInput, setRoutedSubnetsInput] = useState("");
  const [selectedGroupIds, setSelectedGroupIds] = useState<string[]>([]);
  const [keepalive, setKeepalive] = useState("25");
  const [enablePsk, setEnablePsk] = useState(true);
  const [expiryPreset, setExpiryPreset] = useState<ExpiryPreset>("never");
  const [customExpiry, setCustomExpiry] = useState("");
  const [quotaGb, setQuotaGb] = useState("");
  const [downLimitMbps, setDownLimitMbps] = useState("");
  const [upLimitMbps, setUpLimitMbps] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function toggleGroup(groupId: string) {
    setSelectedGroupIds((prev) =>
      prev.includes(groupId) ? prev.filter((id) => id !== groupId) : [...prev, groupId],
    );
  }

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

    const quotaParsed = parseQuotaGbToBytes(quotaGb);
    if (!quotaParsed.valid) {
      setError(quotaParsed.error ?? "Invalid quota value.");
      return;
    }
    const downParsed = parseMbpsToKbps(downLimitMbps, "Download rate limit");
    if (!downParsed.valid) {
      setError(downParsed.error ?? "Invalid download limit.");
      return;
    }
    const upParsed = parseMbpsToKbps(upLimitMbps, "Upload rate limit");
    if (!upParsed.valid) {
      setError(upParsed.error ?? "Invalid upload limit.");
      return;
    }

    setSubmitting(true);
    try {
      const payload = {
        alias: alias.trim(),
        remark: remark.trim(),
        tunnel_ip: tunnelIp.trim() ? tunnelIp.trim() : null,
        ...(clientAllowedIps.trim() ? { client_allowed_ips: clientAllowedIps.trim() } : {}),
        routed_subnets: parseSubnetsInput(routedSubnetsInput),
        group_ids: selectedGroupIds,
        persistent_keepalive: parsedKeepalive,
        enable_preshared_key: enablePsk,
        expires_at: expiryResult.expiresAt,
        quota_bytes: quotaParsed.value,
        rate_limit_down_kbps: downParsed.value,
        rate_limit_up_kbps: upParsed.value,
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
      <div className="max-h-[92vh] w-full max-w-lg overflow-y-auto rounded-xl border border-strong bg-surface shadow-2xl">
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
              placeholder={(() => {
                const selfSubnets = new Set(parseSubnetsInput(routedSubnetsInput));
                const others = advertisedSubnets.filter((s) => !selfSubnets.has(s));
                const defaults = [wgSubnetCidr, ...others].filter((v): v is string => Boolean(v));
                return defaults.length > 0
                  ? `Leave blank for auto (${defaults.join(", ")})`
                  : "Leave blank for wg0 subnet (e.g. 0.0.0.0/0 for full tunnel)";
              })()}
              className="w-full rounded-lg border border-subtle bg-input px-3 py-2 font-mono text-sm text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
            />
            <p className="mt-1 text-[11px] text-muted">
              {(() => {
                const selfSubnets = new Set(parseSubnetsInput(routedSubnetsInput));
                const others = advertisedSubnets.filter((s) => !selfSubnets.has(s));
                const defaults = [wgSubnetCidr, ...others].filter((v): v is string => Boolean(v));
                return defaults.length > 0
                  ? `Auto-default (blank): ${defaults.join(", ")}`
                  : "Leave blank to default to wg0 subnet.";
              })()}
            </p>
            <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
              {advertisedSubnets.length > 0 && (
                <>
                  <span className="text-[11px] text-muted">Quick-add peer subnets:</span>
                  {advertisedSubnets.map((cidr) => (
                    <button
                      key={cidr}
                      type="button"
                      onClick={() =>
                        setClientAllowedIps((prev) =>
                          appendSubnetToAllowedIps(prev, cidr, wgSubnetCidr),
                        )
                      }
                      className="rounded border border-subtle bg-surface-subtle px-1.5 py-0.5 font-mono text-[10px] text-secondary hover:border-strong hover:text-primary"
                    >
                      + {cidr}
                    </button>
                  ))}
                </>
              )}
              <button
                type="button"
                onClick={() => setClientAllowedIps("0.0.0.0/0")}
                className="rounded border border-subtle bg-surface-subtle px-1.5 py-0.5 font-mono text-[10px] text-secondary hover:border-strong hover:text-primary"
              >
                Full tunnel (0.0.0.0/0)
              </button>
            </div>
          </div>

          <div>
            <label
              htmlFor="create-routed-subnets"
              className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
            >
              Advertised Subnets (Subnet Router)
            </label>
            <input
              id="create-routed-subnets"
              type="text"
              value={routedSubnetsInput}
              onChange={(e) => setRoutedSubnetsInput(e.target.value)}
              placeholder="e.g. 192.168.10.0/24, 172.16.20.0/24"
              className="w-full rounded-lg border border-subtle bg-input px-3 py-2 font-mono text-sm text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
            />
            <p className="mt-1 text-[11px] text-muted">
              Optional IPv4 LAN CIDRs behind this peer to route through wg0.
            </p>
          </div>

          {groups.length > 0 && (
            <div>
              <div className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary">
                Peer Groups
              </div>
              <div className="flex flex-wrap gap-1.5">
                {groups.map((grp) => {
                  const selected = selectedGroupIds.includes(grp.id);
                  return (
                    <button
                      key={grp.id}
                      type="button"
                      onClick={() => toggleGroup(grp.id)}
                      className={`inline-flex items-center gap-1 rounded-md border px-2.5 py-1 text-xs font-medium transition ${
                        selected
                          ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                          : "border-subtle bg-surface-subtle text-secondary hover:border-strong hover:text-primary"
                      }`}
                    >
                      <Tag className="h-3 w-3" />
                      {grp.name}
                    </button>
                  );
                })}
              </div>
            </div>
          )}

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

          <div className="space-y-3 rounded-lg border border-subtle bg-surface-subtle p-3.5">
            <div className="grid gap-3 sm:grid-cols-3">
              <div>
                <label
                  htmlFor="create-quota-gb"
                  className="mb-1 block text-[11px] font-medium uppercase tracking-wider text-secondary"
                >
                  Quota (GB)
                </label>
                <input
                  id="create-quota-gb"
                  type="number"
                  min={0}
                  step="any"
                  value={quotaGb}
                  onChange={(e) => setQuotaGb(e.target.value)}
                  placeholder="Unlimited"
                  className="w-full rounded-lg border border-subtle bg-input px-2.5 py-1.5 font-mono text-xs text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none"
                />
              </div>
              <div>
                <label
                  htmlFor="create-down-mbps"
                  className="mb-1 block text-[11px] font-medium uppercase tracking-wider text-secondary"
                >
                  Down Limit (Mbps)
                </label>
                <input
                  id="create-down-mbps"
                  type="number"
                  min={0}
                  step="any"
                  value={downLimitMbps}
                  onChange={(e) => setDownLimitMbps(e.target.value)}
                  placeholder="Unlimited"
                  className="w-full rounded-lg border border-subtle bg-input px-2.5 py-1.5 font-mono text-xs text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none"
                />
              </div>
              <div>
                <label
                  htmlFor="create-up-mbps"
                  className="mb-1 block text-[11px] font-medium uppercase tracking-wider text-secondary"
                >
                  Up Limit (Mbps)
                </label>
                <input
                  id="create-up-mbps"
                  type="number"
                  min={0}
                  step="any"
                  value={upLimitMbps}
                  onChange={(e) => setUpLimitMbps(e.target.value)}
                  placeholder="Unlimited"
                  className="w-full rounded-lg border border-subtle bg-input px-2.5 py-1.5 font-mono text-xs text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none"
                />
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] text-muted">Quota presets:</span>
              {[
                { label: "Unlimited", val: "" },
                { label: "10 GB", val: "10" },
                { label: "50 GB", val: "50" },
                { label: "100 GB", val: "100" },
                { label: "500 GB", val: "500" },
              ].map((p) => (
                <button
                  key={p.label}
                  type="button"
                  onClick={() => setQuotaGb(p.val)}
                  className="rounded border border-subtle bg-surface px-2 py-0.5 text-[10px] text-secondary hover:border-strong hover:text-primary"
                >
                  {p.label}
                </button>
              ))}
            </div>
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
  groups,
  wgSubnetCidr,
  advertisedSubnets,
  onClose,
  onUpdated,
}: {
  peer: PeerWithRuntime;
  groups: PeerGroupView[];
  wgSubnetCidr: string | null;
  advertisedSubnets: string[];
  onClose: () => void;
  onUpdated: (updated: PeerWithRuntime) => void;
}) {
  const initialCustomExpiry = toLocalDatetimeInputValue(peer.expires_at);
  const [alias, setAlias] = useState(peer.alias);
  const [remark, setRemark] = useState(peer.remark);
  const [clientAllowedIps, setClientAllowedIps] = useState(peer.client_allowed_ips);
  const [routedSubnetsInput, setRoutedSubnetsInput] = useState(peer.routed_subnets.join(", "));
  const [selectedGroupIds, setSelectedGroupIds] = useState<string[]>(peer.groups.map((g) => g.id));
  const [keepalive, setKeepalive] = useState(String(peer.persistent_keepalive));
  const [expiryPreset, setExpiryPreset] = useState<ExpiryPreset>(
    peer.expires_at ? "custom" : "never",
  );
  const [customExpiry, setCustomExpiry] = useState(initialCustomExpiry);
  const [quotaGb, setQuotaGb] = useState(bytesToGbInput(peer.quota_bytes));
  const [resetQuota, setResetQuota] = useState(false);
  const [downLimitMbps, setDownLimitMbps] = useState(kbpsToMbpsInput(peer.rate_limit_down_kbps));
  const [upLimitMbps, setUpLimitMbps] = useState(kbpsToMbpsInput(peer.rate_limit_up_kbps));
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function toggleGroup(groupId: string) {
    setSelectedGroupIds((prev) =>
      prev.includes(groupId) ? prev.filter((id) => id !== groupId) : [...prev, groupId],
    );
  }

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

    const quotaParsed = parseQuotaGbToBytes(quotaGb);
    if (!quotaParsed.valid) {
      setError(quotaParsed.error ?? "Invalid quota value.");
      return;
    }
    const downParsed = parseMbpsToKbps(downLimitMbps, "Download rate limit");
    if (!downParsed.valid) {
      setError(downParsed.error ?? "Invalid download limit.");
      return;
    }
    const upParsed = parseMbpsToKbps(upLimitMbps, "Upload rate limit");
    if (!upParsed.valid) {
      setError(upParsed.error ?? "Invalid upload limit.");
      return;
    }

    const payload: UpdatePeerRequest = {
      alias: alias.trim(),
      remark: remark.trim(),
      client_allowed_ips: clientAllowedIps.trim(),
      routed_subnets: parseSubnetsInput(routedSubnetsInput),
      group_ids: selectedGroupIds,
      persistent_keepalive: parsedKeepalive,
      quota_bytes: quotaParsed.value,
      rate_limit_down_kbps: downParsed.value,
      rate_limit_up_kbps: upParsed.value,
      ...(resetQuota ? { reset_quota: true } : {}),
      ...(resetQuota && peer.quota_exceeded ? { enabled: true } : {}),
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

  const otherSubnets = advertisedSubnets.filter((s) => !peer.routed_subnets.includes(s));

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm dark:bg-black/80">
      <div className="max-h-[92vh] w-full max-w-lg overflow-y-auto rounded-xl border border-strong bg-surface shadow-2xl">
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

          {otherSubnets.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] text-muted">Quick-add peer subnets:</span>
              {otherSubnets.map((cidr) => (
                <button
                  key={cidr}
                  type="button"
                  onClick={() =>
                    setClientAllowedIps((prev) =>
                      appendSubnetToAllowedIps(prev, cidr, wgSubnetCidr),
                    )
                  }
                  className="rounded border border-subtle bg-surface-subtle px-1.5 py-0.5 font-mono text-[10px] text-secondary hover:border-strong hover:text-primary"
                >
                  + {cidr}
                </button>
              ))}
            </div>
          )}

          <div>
            <label
              htmlFor="edit-routed-subnets"
              className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
            >
              Advertised Subnets (Subnet Router)
            </label>
            <input
              id="edit-routed-subnets"
              type="text"
              value={routedSubnetsInput}
              onChange={(e) => setRoutedSubnetsInput(e.target.value)}
              placeholder="e.g. 192.168.10.0/24"
              className="w-full rounded-lg border border-subtle bg-input px-3 py-2 font-mono text-sm text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
            />
          </div>

          {groups.length > 0 && (
            <div>
              <div className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary">
                Peer Groups
              </div>
              <div className="flex flex-wrap gap-1.5">
                {groups.map((grp) => {
                  const selected = selectedGroupIds.includes(grp.id);
                  return (
                    <button
                      key={grp.id}
                      type="button"
                      onClick={() => toggleGroup(grp.id)}
                      className={`inline-flex items-center gap-1 rounded-md border px-2.5 py-1 text-xs font-medium transition ${
                        selected
                          ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                          : "border-subtle bg-surface-subtle text-secondary hover:border-strong hover:text-primary"
                      }`}
                    >
                      <Tag className="h-3 w-3" />
                      {grp.name}
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          <div className="space-y-3 rounded-lg border border-subtle bg-surface-subtle p-3.5">
            <div className="grid gap-3 sm:grid-cols-3">
              <div>
                <label
                  htmlFor="edit-quota-gb"
                  className="mb-1 block text-[11px] font-medium uppercase tracking-wider text-secondary"
                >
                  Quota (GB)
                </label>
                <input
                  id="edit-quota-gb"
                  type="number"
                  min={0}
                  step="any"
                  value={quotaGb}
                  onChange={(e) => setQuotaGb(e.target.value)}
                  placeholder="Unlimited"
                  className="w-full rounded-lg border border-subtle bg-input px-2.5 py-1.5 font-mono text-xs text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none"
                />
              </div>
              <div>
                <label
                  htmlFor="edit-down-mbps"
                  className="mb-1 block text-[11px] font-medium uppercase tracking-wider text-secondary"
                >
                  Down Limit (Mbps)
                </label>
                <input
                  id="edit-down-mbps"
                  type="number"
                  min={0}
                  step="any"
                  value={downLimitMbps}
                  onChange={(e) => setDownLimitMbps(e.target.value)}
                  placeholder="Unlimited"
                  className="w-full rounded-lg border border-subtle bg-input px-2.5 py-1.5 font-mono text-xs text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none"
                />
              </div>
              <div>
                <label
                  htmlFor="edit-up-mbps"
                  className="mb-1 block text-[11px] font-medium uppercase tracking-wider text-secondary"
                >
                  Up Limit (Mbps)
                </label>
                <input
                  id="edit-up-mbps"
                  type="number"
                  min={0}
                  step="any"
                  value={upLimitMbps}
                  onChange={(e) => setUpLimitMbps(e.target.value)}
                  placeholder="Unlimited"
                  className="w-full rounded-lg border border-subtle bg-input px-2.5 py-1.5 font-mono text-xs text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none"
                />
              </div>
            </div>
            {peer.quota_bytes !== null && (
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-subtle pt-2.5">
                <span className="text-[11px] text-secondary">
                  Current usage:{" "}
                  <strong className="font-mono text-primary">
                    {formatBytes(peer.quota_used_bytes)} / {formatBytes(peer.quota_bytes)}
                  </strong>
                </span>
                <label className="inline-flex cursor-pointer items-center gap-1.5 text-[11px] font-medium text-primary">
                  <input
                    type="checkbox"
                    checked={resetQuota}
                    onChange={(e) => setResetQuota(e.target.checked)}
                    className="h-3.5 w-3.5 rounded border-strong accent-emerald-600"
                  />
                  Reset Quota Usage{peer.quota_exceeded ? " & Re-enable" : ""}
                </label>
              </div>
            )}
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
  advertisedSubnets,
  onClose,
  onRotated,
}: {
  peer: PeerWithRuntime;
  advertisedSubnets: string[];
  onClose: () => void;
  onRotated: (res: PeerProvisionResponse) => void;
}) {
  const [syncSubnets, setSyncSubnets] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const currentParts = peer.client_allowed_ips
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  const isFullTunnel = currentParts.includes("0.0.0.0/0") || currentParts.includes("::/0");
  const missingSubnets = isFullTunnel
    ? []
    : advertisedSubnets.filter(
        (s) => !peer.routed_subnets.includes(s) && !currentParts.includes(s),
      );
  const effectiveAllowedIps =
    syncSubnets && missingSubnets.length > 0
      ? [...currentParts, ...missingSubnets].join(", ")
      : peer.client_allowed_ips;

  async function handleConfirm() {
    setSubmitting(true);
    setError(null);
    try {
      const res = await api.rotatePeerKeys(peer.id, {
        sync_advertised_subnets: syncSubnets,
      });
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

          <div className="rounded-lg border border-subtle bg-surface-subtle p-3 text-xs">
            <div className="text-[11px] font-medium uppercase tracking-wider text-muted">
              New config AllowedIPs
            </div>
            <div className="mt-1 break-all font-mono text-primary">{effectiveAllowedIps}</div>
          </div>

          {missingSubnets.length > 0 && (
            <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-subtle bg-surface-subtle p-3 text-xs text-primary">
              <input
                type="checkbox"
                checked={syncSubnets}
                onChange={(e) => setSyncSubnets(e.target.checked)}
                className="mt-0.5 h-4 w-4 rounded border-strong accent-emerald-600"
              />
              <span>
                Sync newly advertised subnets (
                <span className="font-mono">+ {missingSubnets.join(", ")}</span>) into the generated
                client config
              </span>
            </label>
          )}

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
