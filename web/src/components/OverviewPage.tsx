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
  PskBadge,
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
      <div className="flex h-64 items-center justify-center rounded-xl border border-zinc-800 bg-zinc-900/50 text-sm text-zinc-400">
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
          <h1 className="text-xl font-semibold tracking-tight text-zinc-100">Overview</h1>
          <p className="mt-0.5 text-xs text-zinc-400">
            Live WireGuard interface telemetry, nftables isolation, and peer activity.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadData(true)}
          disabled={refreshing}
          className="inline-flex items-center gap-2 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 transition hover:border-zinc-700 hover:bg-zinc-800 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      {error && (
        <div className="flex items-center gap-2.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {iface && !iface.configured && (
        <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-amber-500/30 bg-amber-500/10 p-5">
          <div className="flex items-start gap-3">
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-400" />
            <div>
              <h2 className="text-sm font-semibold text-amber-200">
                Interface wg0 is not configured yet
              </h2>
              <p className="mt-1 text-xs text-amber-200/80">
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
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/70 p-5">
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-zinc-800 pb-4">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-zinc-700 bg-zinc-800/80">
                <Server className="h-5 w-5 text-emerald-400" />
              </div>
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-base font-semibold text-zinc-100">
                    {iface.name}
                  </span>
                  <InterfaceStateBadge state={iface.state} />
                  <IsolationBadge enabled={iface.nft_isolate_clients} active={iface.nft_active} />
                  <DriverModeBadge mode={overview.driver_mode} />
                </div>
                <p className="mt-1 text-xs text-zinc-400">
                  {iface.configured
                    ? "WireGuard tunnel interface active and synced with SQLite."
                    : "Awaiting initial keypair generation and interface bring-up."}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => onNavigate("interface")}
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-800/80 px-3 py-1.5 text-xs font-medium text-zinc-200 transition hover:bg-zinc-700"
            >
              {iface.configured ? "Manage Interface" : "Configure wg0"}
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 p-3.5">
              <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                Endpoint
              </div>
              <div className="mt-1.5 truncate font-mono text-sm text-zinc-100">
                {iface.endpoint ? `${iface.endpoint}:${iface.listen_port ?? "—"}` : "—"}
              </div>
            </div>

            <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 p-3.5">
              <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                Tunnel CIDR
              </div>
              <div className="mt-1.5 font-mono text-sm text-emerald-400">
                {iface.address_cidr ?? "—"}
              </div>
            </div>

            <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 p-3.5">
              <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                Listen Port
              </div>
              <div className="mt-1.5 font-mono text-sm text-zinc-100">
                {iface.listen_port ? `UDP/${iface.listen_port}` : "—"}
              </div>
            </div>

            <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 p-3.5">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                  Server Public Key
                </span>
                {iface.public_key && (
                  <button
                    type="button"
                    onClick={() => void copyPublicKey(iface.public_key!)}
                    className="inline-flex items-center gap-1 text-[11px] text-zinc-400 hover:text-zinc-200"
                    title="Copy server public key"
                  >
                    {copiedKey ? (
                      <>
                        <Check className="h-3 w-3 text-emerald-400" />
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
                className="mt-1.5 truncate font-mono text-xs text-zinc-300"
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
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/70 p-4">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-zinc-400">Total Peers</span>
              <Users className="h-4 w-4 text-zinc-500" />
            </div>
            <div className="mt-2 font-mono text-2xl font-semibold text-zinc-100">
              {stats.total_peers}
            </div>
            <div className="mt-1 text-[11px] text-zinc-500">Provisioned in SQLite</div>
          </div>

          <div className="rounded-xl border border-zinc-800 bg-zinc-900/70 p-4">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-zinc-400">Enabled Peers</span>
              <Network className="h-4 w-4 text-cyan-400" />
            </div>
            <div className="mt-2 font-mono text-2xl font-semibold text-zinc-100">
              {stats.enabled_peers}
            </div>
            <div className="mt-1 text-[11px] text-zinc-500">Active on wg0 interface</div>
          </div>

          <div className="rounded-xl border border-zinc-800 bg-zinc-900/70 p-4">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-zinc-400">Online Peers</span>
              <Wifi className="h-4 w-4 text-emerald-400" />
            </div>
            <div className="mt-2 font-mono text-2xl font-semibold text-emerald-400">
              {stats.online_peers}
            </div>
            <div className="mt-1 text-[11px] text-zinc-500">Handshake within 180s</div>
          </div>

          <div className="rounded-xl border border-zinc-800 bg-zinc-900/70 p-4">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-zinc-400">Lifetime Cumulative Traffic</span>
              <ArrowDownUp className="h-4 w-4 text-zinc-500" />
            </div>
            <div className="mt-2 font-mono text-2xl font-semibold text-zinc-100">
              {formatBytes(stats.lifetime_rx_bytes + stats.lifetime_tx_bytes)}
            </div>
            <div className="mt-1 font-mono text-[11px] text-zinc-400">
              Session:{" "}
              <span className="text-emerald-400">↓ {formatBytes(stats.total_rx_bytes)}</span> /{" "}
              <span className="text-cyan-400">↑ {formatBytes(stats.total_tx_bytes)}</span>
            </div>
          </div>
        </div>
      )}

      <div className="rounded-xl border border-zinc-800 bg-zinc-900/70">
        <div className="flex items-center justify-between border-b border-zinc-800 px-5 py-3.5">
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-zinc-100">Recent &amp; Active Peers</h2>
          </div>
          <button
            type="button"
            onClick={() => onNavigate("peers")}
            className="inline-flex items-center gap-1 text-xs font-medium text-emerald-400 hover:text-emerald-300"
          >
            View all peers
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>

        {summaryPeers.length === 0 ? (
          <div className="px-5 py-10 text-center text-xs text-zinc-500">
            No peers provisioned yet. Head to{" "}
            <button
              type="button"
              onClick={() => onNavigate("peers")}
              className="font-medium text-emerald-400 hover:underline"
            >
              Peers
            </button>{" "}
            to add your first client device.
          </div>
        ) : (
          <div className="divide-y divide-zinc-800/80">
            {summaryPeers.map((peer) => (
              <div
                key={peer.id}
                className="flex flex-wrap items-center justify-between gap-4 px-5 py-3.5 hover:bg-zinc-900"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="text-sm font-semibold text-zinc-100">{peer.alias}</span>
                    <span className="rounded border border-zinc-700/80 bg-zinc-950 px-2 py-0.5 font-mono text-xs text-emerald-400">
                      {peer.tunnel_ip}
                    </span>
                    <PeerStatusBadge peer={peer} />
                    <PeerExpiryBadge peer={peer} />
                    <PskBadge active={peer.has_preshared_key} />
                  </div>
                  {peer.remark && (
                    <p className="mt-0.5 truncate text-xs text-zinc-400">{peer.remark}</p>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-6 text-xs">
                  <div>
                    <div className="text-[10px] uppercase tracking-wider text-zinc-500">
                      Endpoint
                    </div>
                    <div className="font-mono text-zinc-300">{peer.runtime.endpoint ?? "—"}</div>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase tracking-wider text-zinc-500">
                      Handshake
                    </div>
                    <div className="font-mono text-zinc-300">
                      {formatRelativeTime(peer.runtime.last_handshake_at)}
                    </div>
                  </div>
                  <div className="text-right">
                    <div className="text-[10px] uppercase tracking-wider text-zinc-500">
                      Lifetime RX / TX
                    </div>
                    <div className="font-mono text-zinc-300">
                      <span className="text-emerald-400">
                        {formatBytes(peer.lifetime_rx_bytes)}
                      </span>{" "}
                      / <span className="text-cyan-400">{formatBytes(peer.lifetime_tx_bytes)}</span>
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
