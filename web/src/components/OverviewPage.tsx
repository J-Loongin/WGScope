import {
  Activity,
  AlertTriangle,
  ArrowDownUp,
  ArrowRight,
  Check,
  Copy,
  Network,
  RefreshCw,
  Server,
  Users,
  Wifi,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { ApiError, api } from "../api/client.ts";
import type { OverviewResponse, PeerWithRuntime } from "../api/types.ts";
import { formatBytes, formatRelativeTime, truncateKey } from "../utils/format.ts";
import {
  DriverModeBadge,
  InterfaceStateBadge,
  IsolationBadge,
  PeerExpiryBadge,
  PeerStatusBadge,
} from "./StatusBadges.tsx";

interface OverviewPageProps {
  onNavigate: (
    tab: "overview" | "topology" | "peers" | "flows" | "acls" | "interface" | "audit",
  ) => void;
  onDriverModeDetected?: (mode: OverviewResponse["driver_mode"]) => void;
}

export function OverviewPage({ onNavigate, onDriverModeDetected }: OverviewPageProps) {
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [peers, setPeers] = useState<PeerWithRuntime[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState(false);

  const loadData = useCallback(
    async (isManual = false) => {
      if (isManual) {
        setRefreshing(true);
      }
      try {
        const [ov, peerList] = await Promise.all([api.getOverview(), api.listPeers("", "all")]);
        setOverview(ov);
        setPeers(peerList.items);
        setError(null);
        onDriverModeDetected?.(ov.driver_mode);
      } catch (err) {
        if (err instanceof ApiError) {
          setError(`${err.message} (${err.code})`);
        } else {
          setError("Failed to load overview metrics.");
        }
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [onDriverModeDetected],
  );

  useEffect(() => {
    void loadData(false);
    const interval = setInterval(() => {
      void loadData(false);
    }, 15000);
    return () => clearInterval(interval);
  }, [loadData]);

  async function copyPublicKey(pubKey: string) {
    try {
      await navigator.clipboard.writeText(pubKey);
      setCopiedKey(true);
      setTimeout(() => setCopiedKey(false), 1800);
    } catch {
      // Ignore clipboard failure
    }
  }

  if (loading && !overview) {
    return (
      <div className="flex h-64 items-center justify-center rounded-xl border border-subtle bg-surface text-sm text-secondary">
        Loading control plane telemetry...
      </div>
    );
  }

  const iface = overview?.interface;
  const stats = overview?.stats;

  // Sort peers: online first, then enabled, then most recent handshake/updated
  const summaryPeers = [...peers]
    .sort((a, b) => {
      if (a.runtime.online !== b.runtime.online) {
        return a.runtime.online ? -1 : 1;
      }
      if (a.enabled !== b.enabled) {
        return a.enabled ? -1 : 1;
      }
      const aTime = a.runtime.last_handshake_at ?? a.updated_at;
      const bTime = b.runtime.last_handshake_at ?? b.updated_at;
      return bTime.localeCompare(aTime);
    })
    .slice(0, 6);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-primary">Overview</h1>
          <p className="mt-0.5 text-[13px] text-secondary">
            Live WireGuard interface telemetry, nftables isolation, and peer activity.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadData(true)}
          disabled={refreshing}
          className="inline-flex items-center gap-2 rounded-lg border border-subtle bg-surface px-3 py-1.5 text-xs font-medium text-secondary shadow-xs transition hover:border-strong hover:bg-surface-hover hover:text-primary disabled:opacity-50 dark:shadow-none"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      {error && (
        <div className="flex items-center gap-2.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-700 dark:text-rose-200">
          <AlertTriangle className="h-4 w-4 shrink-0 text-rose-500 dark:text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {iface && !iface.configured && (
        <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-amber-500/30 bg-amber-500/10 p-5">
          <div className="flex items-start gap-3">
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-600 dark:text-amber-400" />
            <div>
              <h2 className="text-sm font-semibold text-amber-900 dark:text-amber-200">
                Interface wg0 is not configured yet
              </h2>
              <p className="mt-1 text-xs text-amber-800 dark:text-amber-200/80">
                Initialize wg0 with your tunnel CIDR, listen port, and public endpoint before
                provisioning peers.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => onNavigate("interface")}
            className="inline-flex items-center gap-2 rounded-lg bg-amber-500 px-4 py-2 text-xs font-semibold text-zinc-950 transition hover:bg-amber-400"
          >
            Configure wg0
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {overview && iface && (
        <div className="rounded-xl border border-subtle bg-surface p-5 shadow-xs dark:shadow-none">
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-subtle pb-4">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-subtle bg-surface-subtle">
                <Server className="h-5 w-5 text-emerald-600 dark:text-emerald-400" />
              </div>
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-base font-semibold text-primary">
                    {iface.name}
                  </span>
                  <InterfaceStateBadge state={iface.state} />
                  <IsolationBadge enabled={iface.nft_isolate_clients} active={iface.nft_active} />
                  <DriverModeBadge mode={overview.driver_mode} />
                </div>
                <p className="mt-1 text-xs text-secondary">
                  {iface.configured
                    ? "WireGuard tunnel interface active and synced with SQLite."
                    : "Awaiting initial keypair generation and interface bring-up."}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => onNavigate("interface")}
              className="inline-flex items-center gap-1.5 rounded-lg border border-subtle bg-surface px-3 py-1.5 text-xs font-medium text-secondary transition hover:border-strong hover:bg-surface-hover hover:text-primary"
            >
              {iface.configured ? "Manage Interface" : "Configure wg0"}
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-lg border border-subtle bg-surface-subtle/60 p-3.5">
              <div className="text-[11px] font-medium uppercase tracking-wider text-muted">
                Endpoint
              </div>
              <div className="mt-1.5 truncate font-mono text-sm text-primary">
                {iface.endpoint ? `${iface.endpoint}:${iface.listen_port ?? "—"}` : "—"}
              </div>
            </div>

            <div className="rounded-lg border border-subtle bg-surface-subtle/60 p-3.5">
              <div className="text-[11px] font-medium uppercase tracking-wider text-muted">
                Tunnel CIDR
              </div>
              <div className="mt-1.5 font-mono text-sm font-medium text-primary">
                {iface.address_cidr ?? "—"}
              </div>
            </div>

            <div className="rounded-lg border border-subtle bg-surface-subtle/60 p-3.5">
              <div className="text-[11px] font-medium uppercase tracking-wider text-muted">
                Listen Port
              </div>
              <div className="mt-1.5 font-mono text-sm text-primary">
                {iface.listen_port ? `UDP/${iface.listen_port}` : "—"}
              </div>
            </div>

            <div className="rounded-lg border border-subtle bg-surface-subtle/60 p-3.5">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-medium uppercase tracking-wider text-muted">
                  Server Public Key
                </span>
                {iface.public_key && (
                  <button
                    type="button"
                    onClick={() => void copyPublicKey(iface.public_key!)}
                    className="inline-flex items-center gap-1 text-[11px] text-secondary hover:text-primary"
                    title="Copy server public key"
                  >
                    {copiedKey ? (
                      <>
                        <Check className="h-3 w-3 text-emerald-600 dark:text-emerald-400" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" />
                        Copy
                      </>
                    )}
                  </button>
                )}
              </div>
              <div
                className="mt-1.5 truncate font-mono text-sm text-secondary"
                title={iface.public_key ?? ""}
              >
                {truncateKey(iface.public_key, 11)}
              </div>
            </div>
          </div>
        </div>
      )}

      {stats && (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-subtle bg-surface p-4 shadow-xs dark:shadow-none">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-secondary">Total Peers</span>
              <Users className="h-4 w-4 text-muted" />
            </div>
            <div className="mt-2 font-mono text-2xl font-semibold text-primary">
              {stats.total_peers}
            </div>
            <div className="mt-1 text-[11px] text-muted">Provisioned in SQLite</div>
          </div>

          <div className="rounded-xl border border-subtle bg-surface p-4 shadow-xs dark:shadow-none">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-secondary">Enabled Peers</span>
              <Network className="h-4 w-4 text-muted" />
            </div>
            <div className="mt-2 font-mono text-2xl font-semibold text-primary">
              {stats.enabled_peers}
            </div>
            <div className="mt-1 text-[11px] text-muted">Active on wg0 interface</div>
          </div>

          <div className="rounded-xl border border-subtle bg-surface p-4 shadow-xs dark:shadow-none">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-secondary">Online Peers</span>
              <Wifi className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
            </div>
            <div className="mt-2 font-mono text-2xl font-semibold text-emerald-600 dark:text-emerald-400">
              {stats.online_peers}
            </div>
            <div className="mt-1 text-[11px] text-muted">Handshake within 180s</div>
          </div>

          <div className="rounded-xl border border-subtle bg-surface p-4 shadow-xs dark:shadow-none">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-secondary">
                Lifetime Cumulative Traffic
              </span>
              <ArrowDownUp className="h-4 w-4 text-muted" />
            </div>
            <div className="mt-2 font-mono text-2xl font-semibold text-primary">
              {formatBytes(stats.lifetime_rx_bytes + stats.lifetime_tx_bytes)}
            </div>
            <div className="mt-1 font-mono text-[11px] text-secondary">
              Session: <span className="text-emerald-600 dark:text-emerald-400">↓</span>{" "}
              {formatBytes(stats.total_rx_bytes)} /{" "}
              <span className="text-sky-600 dark:text-sky-400">↑</span>{" "}
              {formatBytes(stats.total_tx_bytes)}
            </div>
          </div>
        </div>
      )}

      <div className="rounded-xl border border-subtle bg-surface shadow-xs dark:shadow-none">
        <div className="flex items-center justify-between border-b border-subtle px-5 py-3.5">
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
            <h2 className="text-sm font-semibold text-primary">Recent &amp; Active Peers</h2>
          </div>
          <button
            type="button"
            onClick={() => onNavigate("peers")}
            className="inline-flex items-center gap-1 text-xs font-medium text-emerald-600 hover:text-emerald-500 dark:text-emerald-400 dark:hover:text-emerald-300"
          >
            View all peers
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>

        {summaryPeers.length === 0 ? (
          <div className="px-5 py-10 text-center text-xs text-muted">
            No peers provisioned yet. Head to{" "}
            <button
              type="button"
              onClick={() => onNavigate("peers")}
              className="font-medium text-emerald-600 hover:underline dark:text-emerald-400"
            >
              Peers
            </button>{" "}
            to add your first client device.
          </div>
        ) : (
          <div className="divide-y divide-subtle">
            {summaryPeers.map((peer) => (
              <div
                key={peer.id}
                className="flex flex-wrap items-center justify-between gap-4 px-5 py-3.5 transition hover:bg-surface-hover"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="text-sm font-semibold text-primary">{peer.alias}</span>
                    <span className="rounded border border-subtle bg-surface-subtle px-2 py-0.5 font-mono text-xs text-primary">
                      {peer.tunnel_ip}
                    </span>
                    <PeerStatusBadge peer={peer} />
                    <PeerExpiryBadge peer={peer} />
                  </div>
                  {peer.remark && (
                    <p className="mt-0.5 truncate text-xs text-secondary">{peer.remark}</p>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-6 text-xs">
                  <div>
                    <div className="text-[10px] uppercase tracking-wider text-muted">Endpoint</div>
                    <div className="font-mono text-secondary">{peer.runtime.endpoint ?? "—"}</div>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase tracking-wider text-muted">Handshake</div>
                    <div className="font-mono text-secondary">
                      {formatRelativeTime(peer.runtime.last_handshake_at)}
                    </div>
                  </div>
                  <div className="text-right">
                    <div className="text-[10px] uppercase tracking-wider text-muted">
                      Lifetime RX / TX
                    </div>
                    <div className="font-mono text-primary">
                      <span className="mr-0.5 text-emerald-600 dark:text-emerald-400">↓</span>
                      {formatBytes(peer.lifetime_rx_bytes)} <span className="text-muted">/</span>{" "}
                      <span className="mr-0.5 text-sky-600 dark:text-sky-400">↑</span>
                      {formatBytes(peer.lifetime_tx_bytes)}
                    </div>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
