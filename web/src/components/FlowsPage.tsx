import {
  Activity,
  AlertTriangle,
  ArrowDownUp,
  ArrowRight,
  ChevronLeft,
  ChevronRight,
  Clock,
  Edit3,
  Layers,
  Plus,
  RefreshCw,
  Search,
  Server,
  Tag,
  Trash2,
  X,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError, api } from "../api/client.ts";
import type {
  FlowCollectorMode,
  FlowListResponse,
  FlowProtoFilter,
  FlowRange,
  FlowRecord,
  FlowSort,
  FlowStatusResponse,
  FlowSummaryResponse,
  IpAlias,
  PeerWithRuntime,
} from "../api/types.ts";
import { useTheme } from "../hooks/useTheme.tsx";
import { formatBytes, formatDateTime, formatRelativeTime } from "../utils/format.ts";

export interface FlowNodeFilter {
  ip: string;
  alias: string;
  peer_id: string | null;
}

export interface FlowEdgeFilter {
  src_ip: string;
  src_alias: string;
  dst_ip: string;
  dst_alias: string;
}

interface FlowsPageProps {
  peerFilter: PeerWithRuntime | null;
  nodeFilter: FlowNodeFilter | null;
  edgeFilter: FlowEdgeFilter | null;
  onClearPeerFilter: () => void;
  onClearNodeFilter: () => void;
  onClearEdgeFilter: () => void;
}

const PAGE_SIZE = 50;

const RANGE_OPTIONS: { value: FlowRange; label: string; ms: number }[] = [
  { value: "15m", label: "15m", ms: 15 * 60 * 1000 },
  { value: "1h", label: "1h", ms: 60 * 60 * 1000 },
  { value: "6h", label: "6h", ms: 6 * 60 * 60 * 1000 },
  { value: "24h", label: "24h", ms: 24 * 60 * 60 * 1000 },
  { value: "7d", label: "7d", ms: 7 * 24 * 60 * 60 * 1000 },
];

const PROTO_OPTIONS: { value: FlowProtoFilter; label: string }[] = [
  { value: "all", label: "All" },
  { value: "TCP", label: "TCP" },
  { value: "UDP", label: "UDP" },
  { value: "ICMP", label: "ICMP" },
  { value: "OTHER", label: "OTHER" },
];

const WELL_KNOWN_PORTS: Record<number, string> = {
  22: "SSH",
  53: "DNS",
  80: "HTTP",
  123: "NTP",
  443: "HTTPS",
  5432: "PostgreSQL",
  6379: "Redis",
  8080: "HTTP-Alt",
  51820: "WireGuard",
};

function modeBadgeStyle(mode: FlowCollectorMode): {
  classes: string;
  dot: string;
  label: string;
} {
  if (mode === "ebpf") {
    return {
      classes: "border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
      dot: "bg-emerald-500",
      label: "ebpf",
    };
  }
  if (mode === "mock") {
    return {
      classes: "border-subtle bg-surface-subtle text-secondary",
      dot: "bg-sky-500",
      label: "mock",
    };
  }
  return {
    classes: "border-amber-500/25 bg-amber-500/10 text-amber-700 dark:text-amber-300",
    dot: "bg-amber-500",
    label: "unavailable",
  };
}

function protoBadgeClass(proto: string): string {
  const normalized = proto.toUpperCase();
  if (normalized === "TCP") {
    return "border-sky-500/25 bg-sky-500/10 text-sky-700 dark:text-sky-300";
  }
  if (normalized === "UDP") {
    return "border-indigo-500/25 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300";
  }
  if (normalized === "ICMP") {
    return "border-amber-500/25 bg-amber-500/10 text-amber-700 dark:text-amber-300";
  }
  return "border-subtle bg-surface-subtle text-secondary";
}

function formatBucketLabel(isoString: string, range: FlowRange): string {
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) {
    return isoString;
  }
  if (range === "7d") {
    return date.toLocaleString(undefined, {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    });
  }
  return date.toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

function formatEndpointAddr(ip: string, port: number, proto: string): string {
  const upper = proto.toUpperCase();
  if (upper === "ICMP" || (upper !== "TCP" && upper !== "UDP" && port === 0)) {
    return ip;
  }
  return `${ip}:${port}`;
}

function RoutedViaBadge({
  viaAlias,
  viaIp,
  viaSubnet,
}: {
  viaAlias: string | null;
  viaIp: string | null;
  viaSubnet: string | null;
}) {
  const gatewayLabel = viaAlias || viaIp;
  if (!gatewayLabel) return null;
  return (
    <span
      title={viaSubnet ? `Advertised subnet: ${viaSubnet}` : "Routed LAN host"}
      className="inline-flex items-center rounded-full border border-teal-500/30 bg-teal-500/10 px-1.5 py-0.5 text-[10px] font-medium text-teal-700 dark:text-teal-300"
    >
      via {gatewayLabel}
    </span>
  );
}

function QuickAliasButton({
  ip,
  onQuickAlias,
}: {
  ip: string;
  onQuickAlias: (ip: string) => void;
}) {
  return (
    <button
      type="button"
      onClick={() => onQuickAlias(ip)}
      title={`Set custom alias for ${ip}`}
      aria-label={`Set custom alias for ${ip}`}
      className="inline-flex items-center rounded p-0.5 text-muted transition hover:bg-surface-hover hover:text-primary"
    >
      <Tag className="h-3 w-3" />
    </button>
  );
}

function isValidIpv4(value: string): boolean {
  const parts = value.trim().split(".");
  if (parts.length !== 4) {
    return false;
  }
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) {
      return false;
    }
    const n = Number(part);
    return n >= 0 && n <= 255;
  });
}

export function FlowsPage({
  peerFilter,
  nodeFilter,
  edgeFilter,
  onClearPeerFilter,
  onClearNodeFilter,
  onClearEdgeFilter,
}: FlowsPageProps) {
  const [range, setRange] = useState<FlowRange>("24h");
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [searchQuery, setSearchQuery] = useState("");
  const [protoFilter, setProtoFilter] = useState<FlowProtoFilter>("all");
  const [portInput, setPortInput] = useState("");
  const [sortBy, setSortBy] = useState<FlowSort>("last_seen");
  const [offset, setOffset] = useState(0);

  const [status, setStatus] = useState<FlowStatusResponse | null>(null);
  const [summary, setSummary] = useState<FlowSummaryResponse | null>(null);
  const [flows, setFlows] = useState<FlowListResponse>({ items: [], total: 0 });
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [aliasesModalOpen, setAliasesModalOpen] = useState(false);
  const [aliasModalInitialIp, setAliasModalInitialIp] = useState<string | null>(null);

  function openAliasModal(initialIp: string | null) {
    setAliasModalInitialIp(initialIp);
    setAliasesModalOpen(true);
  }

  // Reset pagination whenever filters or range change
  useEffect(() => {
    setOffset(0);
  }, [
    range,
    searchQuery,
    protoFilter,
    portInput,
    sortBy,
    peerFilter?.id,
    nodeFilter?.ip,
    edgeFilter?.src_ip,
    edgeFilter?.dst_ip,
  ]);

  const loadData = useCallback(
    async (isManual = false) => {
      if (isManual) {
        setRefreshing(true);
      }

      const rangeConfig = RANGE_OPTIONS.find((item) => item.value === range) ?? RANGE_OPTIONS[3];
      const fromIso = new Date(Date.now() - rangeConfig.ms).toISOString();

      const trimmedPort = portInput.trim();
      const parsedPort = trimmedPort ? Number.parseInt(trimmedPort, 10) : undefined;
      const validPort =
        parsedPort !== undefined &&
        Number.isInteger(parsedPort) &&
        parsedPort >= 1 &&
        parsedPort <= 65535
          ? parsedPort
          : undefined;

      const activePeerId = edgeFilter
        ? undefined
        : (peerFilter?.id ?? nodeFilter?.peer_id ?? undefined);
      const effectiveSearch =
        searchQuery.trim() ||
        (!edgeFilter && !peerFilter && nodeFilter && !nodeFilter.peer_id ? nodeFilter.ip : "");

      try {
        const [flowStatus, flowSummary, flowList] = await Promise.all([
          api.getFlowStatus(),
          api.getFlowsSummary(range),
          api.listFlows({
            from: fromIso,
            src_ip: edgeFilter?.src_ip,
            dst_ip: edgeFilter?.dst_ip,
            peer_id: activePeerId,
            proto: protoFilter,
            port: validPort,
            q: effectiveSearch,
            sort: sortBy,
            limit: PAGE_SIZE,
            offset,
          }),
        ]);
        setStatus(flowStatus);
        setSummary(flowSummary);
        setFlows(flowList);
        setError(null);
      } catch (err) {
        if (err instanceof ApiError) {
          setError(`${err.message} (${err.code})`);
        } else {
          setError("Failed to fetch traffic telemetry.");
        }
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [
      range,
      peerFilter?.id,
      nodeFilter,
      edgeFilter,
      protoFilter,
      portInput,
      searchQuery,
      sortBy,
      offset,
    ],
  );

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadData(false);
    }, 120);
    return () => clearTimeout(timer);
  }, [loadData]);

  useEffect(() => {
    if (!autoRefresh) {
      return undefined;
    }
    const interval = setInterval(() => {
      void loadData(false);
    }, 10000);
    return () => clearInterval(interval);
  }, [autoRefresh, loadData]);

  const currentPage = Math.floor(offset / PAGE_SIZE) + 1;
  const totalPages = Math.max(1, Math.ceil(flows.total / PAGE_SIZE));
  const modeStyle = status ? modeBadgeStyle(status.mode) : null;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-primary">Traffic</h1>
          <p className="mt-0.5 text-[13px] text-secondary">
            5-tuple eBPF flow telemetry, top talkers, port breakdown, and custom IP aliases.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Range Selector */}
          <div className="flex items-center gap-0.5 rounded-lg border border-subtle bg-surface-subtle p-1">
            {RANGE_OPTIONS.map((opt) => {
              const active = range === opt.value;
              return (
                <button
                  key={opt.value}
                  type="button"
                  onClick={() => setRange(opt.value)}
                  className={`rounded-md px-2.5 py-1 font-mono text-xs font-medium transition ${
                    active
                      ? "bg-surface text-primary shadow-xs ring-1 ring-subtle"
                      : "text-muted hover:text-primary"
                  }`}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>

          {/* 10s Auto-Refresh Toggle */}
          <button
            type="button"
            role="switch"
            aria-checked={autoRefresh}
            onClick={() => setAutoRefresh((v) => !v)}
            className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
              autoRefresh
                ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                : "border-subtle bg-surface text-secondary hover:text-primary"
            }`}
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                autoRefresh ? "animate-pulse bg-emerald-500" : "bg-muted"
              }`}
            />
            Auto 10s
          </button>

          {/* Manual Refresh */}
          <button
            type="button"
            onClick={() => void loadData(true)}
            disabled={refreshing}
            className="inline-flex items-center gap-1.5 rounded-lg border border-subtle bg-surface px-3 py-1.5 text-xs font-medium text-secondary shadow-xs transition hover:border-strong hover:bg-surface-hover hover:text-primary disabled:opacity-50 dark:shadow-none"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
            Refresh
          </button>

          {/* IP Aliases Modal Trigger */}
          <button
            type="button"
            onClick={() => openAliasModal(null)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-subtle bg-surface px-3 py-1.5 text-xs font-medium text-secondary shadow-xs transition hover:border-strong hover:bg-surface-hover hover:text-primary dark:shadow-none"
          >
            <Tag className="h-3.5 w-3.5 text-muted" />
            IP Aliases
          </button>
        </div>
      </div>

      {/* Collector Status Banner */}
      {status && modeStyle && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-subtle bg-surface px-4 py-3 shadow-xs dark:shadow-none">
            <div className="flex flex-wrap items-center gap-2.5">
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-xs font-medium ${modeStyle.classes}`}
              >
                <span className={`h-1.5 w-1.5 rounded-full ${modeStyle.dot}`} />
                collector:{modeStyle.label}
              </span>

              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                  status.attached
                    ? "border-subtle bg-surface-subtle text-secondary"
                    : "border-amber-500/25 bg-amber-500/10 text-amber-700 dark:text-amber-300"
                }`}
              >
                <Activity
                  className={`h-3 w-3 ${
                    status.attached
                      ? "text-emerald-600 dark:text-emerald-400"
                      : "text-amber-600 dark:text-amber-400"
                  }`}
                />
                {status.attached
                  ? `Attached (${status.interface})`
                  : `Detached (${status.interface})`}
              </span>

              <span className="inline-flex items-center gap-1.5 rounded-full border border-subtle bg-surface-subtle px-2.5 py-0.5 font-mono text-xs text-secondary">
                <Layers className="h-3 w-3 text-muted" />
                {status.active_map_entries} active map{" "}
                {status.active_map_entries === 1 ? "entry" : "entries"}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-muted">
              <span className="inline-flex items-center gap-1">
                <Clock className="h-3 w-3" />
                {status.retention_days}d retention
              </span>
              <span>|</span>
              <span>{status.flush_interval_secs}s flush</span>
            </div>
          </div>

          {status.last_error && (
            <div className="flex items-start gap-2.5 rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-800 dark:text-amber-200">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
              <div>
                <span className="font-semibold text-amber-900 dark:text-amber-100">
                  Collector Warning:{" "}
                </span>
                <span className="font-mono">{status.last_error}</span>
              </div>
            </div>
          )}
        </div>
      )}

      {error && (
        <div className="flex items-center gap-2.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-700 dark:text-rose-200">
          <AlertTriangle className="h-4 w-4 shrink-0 text-rose-500 dark:text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      <TrafficTrendChart summary={summary} range={range} loading={loading} />

      {/* Top Talkers & Ports Summary Cards */}
      <div className="grid gap-4 lg:grid-cols-3">
        <TopEndpointsCard
          title="Top Sources"
          subtitle="Highest outbound tunnel sources"
          items={summary?.top_sources ?? []}
          accent="sky"
          onQuickAlias={(ip) => openAliasModal(ip)}
        />
        <TopEndpointsCard
          title="Top Destinations"
          subtitle="Highest targeted destinations"
          items={summary?.top_destinations ?? []}
          accent="emerald"
          onQuickAlias={(ip) => openAliasModal(ip)}
        />
        <TopPortsCard items={summary?.top_ports ?? []} />
      </div>

      {/* 5-Tuple Flow Audit Table */}
      <div className="overflow-hidden rounded-xl border border-subtle bg-surface shadow-xs dark:shadow-none">
        <div className="space-y-3 border-b border-subtle px-5 py-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <ArrowDownUp className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
              <h2 className="text-sm font-semibold text-primary">5-Tuple Flow Audit</h2>
              {peerFilter && (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-700 dark:text-emerald-300">
                  <span>
                    Peer: <strong className="font-semibold">{peerFilter.alias}</strong>{" "}
                    <span className="font-mono text-[11px] opacity-85">
                      ({peerFilter.tunnel_ip})
                    </span>
                  </span>
                  <button
                    type="button"
                    onClick={onClearPeerFilter}
                    aria-label="Clear peer filter"
                    className="rounded-full p-0.5 hover:bg-emerald-500/20"
                  >
                    <X className="h-3 w-3" />
                  </button>
                </span>
              )}
              {nodeFilter && (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-subtle bg-surface-subtle px-2.5 py-0.5 text-xs font-medium text-primary">
                  <span>
                    Node:{" "}
                    <strong className="font-semibold">{nodeFilter.alias || nodeFilter.ip}</strong>{" "}
                    <span className="font-mono text-[11px] text-secondary">({nodeFilter.ip})</span>
                  </span>
                  <button
                    type="button"
                    onClick={onClearNodeFilter}
                    aria-label="Clear node filter"
                    className="rounded-full p-0.5 text-muted hover:bg-surface-hover hover:text-primary"
                  >
                    <X className="h-3 w-3" />
                  </button>
                </span>
              )}
              {edgeFilter && (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-subtle bg-surface-subtle px-2.5 py-0.5 text-xs font-medium text-primary">
                  <span>
                    Link:{" "}
                    <strong className="font-semibold">
                      {edgeFilter.src_alias || edgeFilter.src_ip}
                    </strong>{" "}
                    →{" "}
                    <strong className="font-semibold">
                      {edgeFilter.dst_alias || edgeFilter.dst_ip}
                    </strong>{" "}
                    <span className="font-mono text-[11px] text-secondary">
                      ({edgeFilter.src_ip} → {edgeFilter.dst_ip})
                    </span>
                  </span>
                  <button
                    type="button"
                    onClick={onClearEdgeFilter}
                    aria-label="Clear link filter"
                    className="rounded-full p-0.5 text-muted hover:bg-surface-hover hover:text-primary"
                  >
                    <X className="h-3 w-3" />
                  </button>
                </span>
              )}
            </div>

            <span className="font-mono text-xs text-secondary">
              {flows.total} {flows.total === 1 ? "flow" : "flows"}
            </span>
          </div>

          {/* Filter Controls */}
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="relative min-w-[220px] flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search IP, alias, protocol, or port..."
                className="w-full rounded-lg border border-subtle bg-input py-1.5 pl-8 pr-3 text-xs text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
              />
            </div>

            {/* Protocol filter */}
            <div className="flex items-center gap-0.5 rounded-lg border border-subtle bg-surface-subtle p-1">
              {PROTO_OPTIONS.map((opt) => {
                const active = protoFilter === opt.value;
                return (
                  <button
                    key={opt.value}
                    type="button"
                    onClick={() => setProtoFilter(opt.value)}
                    className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                      active
                        ? "bg-surface text-primary shadow-xs ring-1 ring-subtle"
                        : "text-muted hover:text-primary"
                    }`}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>

            {/* Port filter */}
            <input
              type="number"
              min={1}
              max={65535}
              value={portInput}
              onChange={(e) => setPortInput(e.target.value)}
              placeholder="Port"
              aria-label="Filter by port"
              className="w-24 rounded-lg border border-subtle bg-input px-2.5 py-1.5 font-mono text-xs text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/30"
            />

            {/* Sort toggle */}
            <div className="flex items-center gap-0.5 rounded-lg border border-subtle bg-surface-subtle p-1">
              <button
                type="button"
                onClick={() => setSortBy("last_seen")}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                  sortBy === "last_seen"
                    ? "bg-surface text-primary shadow-xs ring-1 ring-subtle"
                    : "text-muted hover:text-primary"
                }`}
              >
                Last Seen
              </button>
              <button
                type="button"
                onClick={() => setSortBy("bytes")}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                  sortBy === "bytes"
                    ? "bg-surface text-primary shadow-xs ring-1 ring-subtle"
                    : "text-muted hover:text-primary"
                }`}
              >
                Top Bytes
              </button>
            </div>
          </div>
        </div>

        {loading && flows.items.length === 0 ? (
          <div className="flex h-48 items-center justify-center text-xs text-secondary">
            Loading 5-tuple flow telemetry...
          </div>
        ) : flows.items.length === 0 ? (
          <div className="px-5 py-12 text-center text-xs text-muted">
            No flow records matched the current time window and filters.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-subtle bg-surface-subtle text-[11px] uppercase tracking-wider text-muted">
                  <th className="px-4 py-3 font-medium">Source → Destination</th>
                  <th className="px-4 py-3 font-medium">Protocol</th>
                  <th className="px-4 py-3 font-medium">First / Last Seen</th>
                  <th className="px-4 py-3 text-right font-medium">Sent / Recv</th>
                  <th className="px-4 py-3 text-right font-medium">Total</th>
                  <th className="px-4 py-3 text-right font-medium">Packets</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-subtle">
                {flows.items.map((flow) => (
                  <FlowRow key={flow.id} flow={flow} onQuickAlias={(ip) => openAliasModal(ip)} />
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="flex items-center justify-between border-t border-subtle bg-surface-subtle px-5 py-3">
          <span className="font-mono text-xs text-secondary">
            Page {currentPage} of {totalPages}
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={offset === 0 || loading}
              onClick={() => setOffset((prev) => Math.max(0, prev - PAGE_SIZE))}
              className="inline-flex items-center gap-1 rounded-lg border border-subtle bg-surface px-3 py-1.5 text-xs font-medium text-secondary transition hover:border-strong hover:bg-surface-hover hover:text-primary disabled:cursor-not-allowed disabled:opacity-40"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
              Previous
            </button>
            <button
              type="button"
              disabled={offset + PAGE_SIZE >= flows.total || loading}
              onClick={() => setOffset((prev) => prev + PAGE_SIZE)}
              className="inline-flex items-center gap-1 rounded-lg border border-subtle bg-surface px-3 py-1.5 text-xs font-medium text-secondary transition hover:border-strong hover:bg-surface-hover hover:text-primary disabled:cursor-not-allowed disabled:opacity-40"
            >
              Next
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>

      {aliasesModalOpen && (
        <IpAliasesModal
          initialIp={aliasModalInitialIp}
          onClose={() => {
            setAliasesModalOpen(false);
            setAliasModalInitialIp(null);
          }}
          onUpdated={() => void loadData(false)}
        />
      )}
    </div>
  );
}

function FlowEndpointCell({
  ip,
  port,
  proto,
  alias,
  routedViaIp,
  routedViaAlias,
  routedViaSubnet,
  onQuickAlias,
}: {
  ip: string;
  port: number;
  proto: string;
  alias: string;
  routedViaIp: string | null;
  routedViaAlias: string | null;
  routedViaSubnet: string | null;
  onQuickAlias: (ip: string) => void;
}) {
  const addr = formatEndpointAddr(ip, port, proto);
  const hasRoutedVia = Boolean(routedViaAlias || routedViaIp);

  if (alias) {
    return (
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-xs font-semibold text-primary">{alias}</span>
          <RoutedViaBadge
            viaAlias={routedViaAlias}
            viaIp={routedViaIp}
            viaSubnet={routedViaSubnet}
          />
        </div>
        <div className="font-mono text-[11px] text-secondary">{addr}</div>
      </div>
    );
  }

  if (hasRoutedVia) {
    return (
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="font-mono text-xs font-semibold text-primary">{addr}</span>
          <RoutedViaBadge
            viaAlias={routedViaAlias}
            viaIp={routedViaIp}
            viaSubnet={routedViaSubnet}
          />
          <QuickAliasButton ip={ip} onQuickAlias={onQuickAlias} />
        </div>
        <div className="font-mono text-[10px] text-muted">{routedViaSubnet || "Routed LAN"}</div>
      </div>
    );
  }

  return (
    <div className="min-w-0">
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="font-mono text-xs font-semibold text-primary">{addr}</span>
        <QuickAliasButton ip={ip} onQuickAlias={onQuickAlias} />
      </div>
      <div className="text-[10px] text-muted">Unaliased</div>
    </div>
  );
}

function FlowRow({ flow, onQuickAlias }: { flow: FlowRecord; onQuickAlias: (ip: string) => void }) {
  const totalPackets = flow.packets_sent + flow.packets_recv;
  return (
    <tr className="transition hover:bg-surface-hover">
      <td className="px-4 py-3">
        <div className="flex flex-wrap items-center gap-2">
          {/* Source */}
          <FlowEndpointCell
            ip={flow.src_ip}
            port={flow.src_port}
            proto={flow.proto}
            alias={flow.src_alias_snapshot}
            routedViaIp={flow.src_routed_via_ip}
            routedViaAlias={flow.src_routed_via_alias}
            routedViaSubnet={flow.src_routed_via_subnet}
            onQuickAlias={onQuickAlias}
          />

          <ArrowRight className="h-3.5 w-3.5 shrink-0 text-muted" />

          {/* Destination */}
          <FlowEndpointCell
            ip={flow.dst_ip}
            port={flow.dst_port}
            proto={flow.proto}
            alias={flow.dst_alias_snapshot}
            routedViaIp={flow.dst_routed_via_ip}
            routedViaAlias={flow.dst_routed_via_alias}
            routedViaSubnet={flow.dst_routed_via_subnet}
            onQuickAlias={onQuickAlias}
          />
        </div>
      </td>

      <td className="whitespace-nowrap px-4 py-3">
        <span
          className={`inline-block rounded border px-2 py-0.5 font-mono text-[11px] font-medium ${protoBadgeClass(flow.proto)}`}
        >
          {flow.proto}
        </span>
      </td>

      <td className="whitespace-nowrap px-4 py-3">
        <div
          className="font-mono text-xs text-primary"
          title={`Last seen: ${formatDateTime(flow.last_seen_at)}`}
        >
          {formatRelativeTime(flow.last_seen_at)}
        </div>
        <div className="font-mono text-[10px] text-muted">
          {formatDateTime(flow.first_seen_at)} → {formatDateTime(flow.last_seen_at)}
        </div>
      </td>

      <td className="whitespace-nowrap px-4 py-3 text-right font-mono text-[11px] text-primary">
        <div>
          <span className="mr-0.5 text-sky-600 dark:text-sky-400">↑</span>
          {formatBytes(flow.bytes_sent)}
        </div>
        <div>
          <span className="mr-0.5 text-emerald-600 dark:text-emerald-400">↓</span>
          {formatBytes(flow.bytes_recv)}
        </div>
      </td>

      <td className="whitespace-nowrap px-4 py-3 text-right font-mono text-xs font-semibold text-primary">
        {formatBytes(flow.total_bytes)}
      </td>

      <td className="whitespace-nowrap px-4 py-3 text-right font-mono text-[11px] text-secondary">
        <div>{totalPackets.toLocaleString()}</div>
        <div className="text-[10px] text-muted">
          ↑{flow.packets_sent} / ↓{flow.packets_recv}
        </div>
      </td>
    </tr>
  );
}

function TrafficTrendChart({
  summary,
  range,
  loading,
}: {
  summary: FlowSummaryResponse | null;
  range: FlowRange;
  loading: boolean;
}) {
  const { resolvedTheme } = useTheme();
  const isDark = resolvedTheme === "dark";
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const points = summary?.timeseries ?? [];

  const width = 800;
  const height = 220;
  const pad = { top: 18, right: 16, bottom: 28, left: 64 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;

  const maxTotal = points.reduce((max, pt) => Math.max(max, pt.bytes_sent + pt.bytes_recv), 0);
  const yMax = maxTotal > 0 ? maxTotal : 1;

  const barStep = points.length > 0 ? plotW / points.length : plotW;
  const barWidth = Math.max(3, Math.min(28, barStep * 0.65));

  const yTicks = [0, 0.33, 0.67, 1].map((ratio) => ({
    ratio,
    y: pad.top + plotH * (1 - ratio),
    value: maxTotal * ratio,
  }));

  const xTickCount = Math.min(6, points.length);
  const xTickIndices: number[] = [];
  if (points.length === 1) {
    xTickIndices.push(0);
  } else if (xTickCount > 1) {
    for (let i = 0; i < xTickCount; i += 1) {
      const idx = Math.round((i * (points.length - 1)) / (xTickCount - 1));
      if (!xTickIndices.includes(idx)) {
        xTickIndices.push(idx);
      }
    }
  }

  const hoveredPoint = hoveredIdx !== null ? points[hoveredIdx] : undefined;

  const gridStroke = isDark ? "#27272a" : "#e2e8f0";
  const labelFill = isDark ? "#71717a" : "#64748b";
  const hoverColFill = isDark ? "rgba(255,255,255,0.04)" : "rgba(15,23,42,0.04)";
  const recvColor = isDark ? "#10b981" : "#059669";
  const recvHoverColor = isDark ? "#34d399" : "#10b981";
  const sentColor = isDark ? "#0ea5e9" : "#0284c7";
  const sentHoverColor = isDark ? "#38bdf8" : "#0ea5e9";

  return (
    <div className="rounded-xl border border-subtle bg-surface p-5 shadow-xs dark:shadow-none">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-primary">Traffic Trend ({range})</h2>
          <p className="mt-0.5 text-[11px] text-secondary">
            Stacked Sent vs Received bytes across 1-minute / aggregated buckets
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-4 text-xs">
          <div className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-sky-500" />
            <span className="text-secondary">Sent:</span>
            <span className="font-mono font-semibold text-primary">
              {formatBytes(summary?.total_bytes_sent ?? 0)}
            </span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-emerald-500" />
            <span className="text-secondary">Recv:</span>
            <span className="font-mono font-semibold text-primary">
              {formatBytes(summary?.total_bytes_recv ?? 0)}
            </span>
          </div>
          <div className="font-mono text-secondary">
            {(summary?.total_flows ?? 0).toLocaleString()}{" "}
            {(summary?.total_flows ?? 0) === 1 ? "flow" : "flows"}
          </div>
        </div>
      </div>

      {loading && points.length === 0 ? (
        <div className="flex h-52 items-center justify-center text-xs text-muted">
          Loading traffic timeseries...
        </div>
      ) : points.length === 0 ? (
        <div className="flex h-52 items-center justify-center rounded-lg border border-dashed border-subtle bg-surface-subtle text-xs text-muted">
          No traffic buckets recorded in this window.
        </div>
      ) : (
        <div className="relative">
          <svg
            viewBox={`0 0 ${width} ${height}`}
            className="h-56 w-full select-none overflow-visible"
            role="img"
            aria-label="Traffic trend stacked bar chart"
          >
            {/* Horizontal grid lines */}
            {yTicks.map((tick) => (
              <g key={tick.ratio}>
                <line
                  x1={pad.left}
                  y1={tick.y}
                  x2={width - pad.right}
                  y2={tick.y}
                  stroke={gridStroke}
                  strokeDasharray={tick.ratio === 0 ? undefined : "3 3"}
                  strokeWidth={1}
                />
                <text
                  x={pad.left - 8}
                  y={tick.y + 3}
                  textAnchor="end"
                  fill={labelFill}
                  className="font-mono text-[10px]"
                >
                  {formatBytes(tick.value)}
                </text>
              </g>
            ))}

            {/* Bars + Hover hit areas */}
            {points.map((pt, idx) => {
              const xCenter = pad.left + (idx + 0.5) * barStep;
              const xBar = xCenter - barWidth / 2;

              const total = pt.bytes_sent + pt.bytes_recv;
              const recvH = pt.bytes_recv > 0 ? Math.max(2, (pt.bytes_recv / yMax) * plotH) : 0;
              const sentH = pt.bytes_sent > 0 ? Math.max(2, (pt.bytes_sent / yMax) * plotH) : 0;
              const clampedTotalH = Math.min(plotH, recvH + sentH);
              const adjustedRecvH = total > 0 ? Math.min(recvH, clampedTotalH) : 0;
              const adjustedSentH = total > 0 ? Math.max(0, clampedTotalH - adjustedRecvH) : 0;

              const yRecv = pad.top + plotH - adjustedRecvH;
              const ySent = yRecv - adjustedSentH;
              const isHovered = hoveredIdx === idx;

              return (
                <g
                  key={pt.bucket}
                  onMouseEnter={() => setHoveredIdx(idx)}
                  onMouseLeave={() => setHoveredIdx(null)}
                >
                  {isHovered && (
                    <rect
                      x={pad.left + idx * barStep}
                      y={pad.top}
                      width={barStep}
                      height={plotH}
                      fill={hoverColFill}
                    />
                  )}

                  {adjustedRecvH > 0 && (
                    <rect
                      x={xBar}
                      y={yRecv}
                      width={barWidth}
                      height={adjustedRecvH}
                      rx={adjustedSentH > 0 ? 0 : 2}
                      fill={isHovered ? recvHoverColor : recvColor}
                      opacity={isHovered ? 1 : 0.85}
                    />
                  )}

                  {adjustedSentH > 0 && (
                    <rect
                      x={xBar}
                      y={ySent}
                      width={barWidth}
                      height={adjustedSentH}
                      rx={2}
                      fill={isHovered ? sentHoverColor : sentColor}
                      opacity={isHovered ? 1 : 0.85}
                    />
                  )}

                  {/* Full column hit target */}
                  <rect
                    x={pad.left + idx * barStep}
                    y={pad.top}
                    width={barStep}
                    height={plotH}
                    fill="transparent"
                    className="cursor-crosshair"
                  />
                </g>
              );
            })}

            {/* X-axis tick labels */}
            {xTickIndices.map((idx) => {
              const pt = points[idx];
              if (!pt) {
                return null;
              }
              const xCenter = pad.left + (idx + 0.5) * barStep;
              return (
                <text
                  key={pt.bucket}
                  x={xCenter}
                  y={height - 6}
                  textAnchor="middle"
                  fill={labelFill}
                  className="font-mono text-[10px]"
                >
                  {formatBucketLabel(pt.bucket, range)}
                </text>
              );
            })}
          </svg>

          {/* Floating Tooltip */}
          {hoveredPoint && hoveredIdx !== null && (
            <div
              className="pointer-events-none absolute top-2 z-10 w-52 rounded-lg border border-strong bg-surface p-2.5 text-[11px] shadow-xl"
              style={{
                left:
                  hoveredIdx > points.length * 0.65
                    ? undefined
                    : `${Math.min(72, Math.max(8, ((hoveredIdx + 0.5) / points.length) * 86))}%`,
                right: hoveredIdx > points.length * 0.65 ? "12px" : undefined,
              }}
            >
              <div className="mb-1.5 border-b border-subtle pb-1 font-mono text-[10px] text-muted">
                {formatDateTime(hoveredPoint.bucket)}
              </div>
              <div className="space-y-1 font-mono">
                <div className="flex justify-between">
                  <span className="text-sky-600 dark:text-sky-400">Sent</span>
                  <span className="text-primary">{formatBytes(hoveredPoint.bytes_sent)}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-emerald-600 dark:text-emerald-400">Recv</span>
                  <span className="text-primary">{formatBytes(hoveredPoint.bytes_recv)}</span>
                </div>
                <div className="flex justify-between border-t border-subtle pt-1">
                  <span className="text-muted">Flows</span>
                  <span className="text-secondary">{hoveredPoint.flows}</span>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function TopEndpointsCard({
  title,
  subtitle,
  items,
  accent,
  onQuickAlias,
}: {
  title: string;
  subtitle: string;
  items: FlowSummaryResponse["top_sources"];
  accent: "sky" | "emerald";
  onQuickAlias: (ip: string) => void;
}) {
  const maxBytes = items.reduce((max, item) => Math.max(max, item.total_bytes), 0);

  return (
    <div className="rounded-xl border border-subtle bg-surface p-4 shadow-xs dark:shadow-none">
      <div className="mb-3 flex items-center justify-between">
        <div>
          <h3 className="text-sm font-semibold text-primary">{title}</h3>
          <p className="text-[11px] text-muted">{subtitle}</p>
        </div>
        <Server className="h-4 w-4 text-muted" />
      </div>

      {items.length === 0 ? (
        <div className="py-8 text-center text-xs text-muted">No endpoint activity recorded.</div>
      ) : (
        <div className="space-y-2.5">
          {items.slice(0, 5).map((item) => {
            const pct =
              maxBytes > 0 ? Math.max(4, Math.round((item.total_bytes / maxBytes) * 100)) : 0;
            const hasRoutedVia = Boolean(item.routed_via_alias || item.routed_via_ip);
            return (
              <div
                key={item.ip}
                className="rounded-lg border border-subtle bg-surface-subtle/60 px-3 py-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    {item.alias ? (
                      <>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="truncate text-xs font-semibold text-primary">
                            {item.alias}
                          </span>
                          <RoutedViaBadge
                            viaAlias={item.routed_via_alias}
                            viaIp={item.routed_via_ip}
                            viaSubnet={item.routed_via_subnet}
                          />
                        </div>
                        <div className="font-mono text-[11px] text-secondary">{item.ip}</div>
                      </>
                    ) : (
                      <>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-mono text-xs font-semibold text-primary">
                            {item.ip}
                          </span>
                          <RoutedViaBadge
                            viaAlias={item.routed_via_alias}
                            viaIp={item.routed_via_ip}
                            viaSubnet={item.routed_via_subnet}
                          />
                          <QuickAliasButton ip={item.ip} onQuickAlias={onQuickAlias} />
                        </div>
                        <div className="text-[10px] text-muted">
                          {hasRoutedVia ? (
                            <span className="font-mono">
                              {item.routed_via_subnet || "Routed LAN"}
                            </span>
                          ) : (
                            "Unaliased"
                          )}
                        </div>
                      </>
                    )}
                  </div>
                  <div className="shrink-0 text-right">
                    <div className="font-mono text-xs font-semibold text-primary">
                      {formatBytes(item.total_bytes)}
                    </div>
                    <div className="font-mono text-[10px] text-muted">
                      {item.flows} {item.flows === 1 ? "flow" : "flows"}
                    </div>
                  </div>
                </div>
                <div className="mt-2 h-1 w-full overflow-hidden rounded-full bg-subtle">
                  <div
                    className={`h-full rounded-full ${
                      accent === "sky" ? "bg-sky-500/80" : "bg-emerald-500/80"
                    }`}
                    style={{ width: `${pct}%` }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

function TopPortsCard({ items }: { items: FlowSummaryResponse["top_ports"] }) {
  const maxBytes = items.reduce((max, item) => Math.max(max, item.total_bytes), 0);

  return (
    <div className="rounded-xl border border-subtle bg-surface p-4 shadow-xs dark:shadow-none">
      <div className="mb-3 flex items-center justify-between">
        <div>
          <h3 className="text-sm font-semibold text-primary">Top Ports / Services</h3>
          <p className="text-[11px] text-muted">Dominant L4 protocols and ports</p>
        </div>
        <Layers className="h-4 w-4 text-muted" />
      </div>

      {items.length === 0 ? (
        <div className="py-8 text-center text-xs text-muted">No port breakdown recorded.</div>
      ) : (
        <div className="space-y-2.5">
          {items.slice(0, 5).map((item) => {
            const pct =
              maxBytes > 0 ? Math.max(4, Math.round((item.total_bytes / maxBytes) * 100)) : 0;
            const service = WELL_KNOWN_PORTS[item.port];
            return (
              <div
                key={`${item.proto}:${item.port}`}
                className="rounded-lg border border-subtle bg-surface-subtle/60 px-3 py-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span
                      className={`rounded border px-2 py-0.5 font-mono text-[11px] font-medium ${protoBadgeClass(item.proto)}`}
                    >
                      {item.proto}:{item.port}
                    </span>
                    {service && (
                      <span className="font-mono text-[11px] text-secondary">{service}</span>
                    )}
                  </div>
                  <div className="shrink-0 text-right">
                    <div className="font-mono text-xs font-semibold text-primary">
                      {formatBytes(item.total_bytes)}
                    </div>
                    <div className="font-mono text-[10px] text-muted">
                      {item.flows} {item.flows === 1 ? "flow" : "flows"}
                    </div>
                  </div>
                </div>
                <div className="mt-2 h-1 w-full overflow-hidden rounded-full bg-subtle">
                  <div
                    className="h-full rounded-full bg-indigo-500/75"
                    style={{ width: `${pct}%` }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

function IpAliasesModal({
  initialIp,
  onClose,
  onUpdated,
}: {
  initialIp: string | null;
  onClose: () => void;
  onUpdated: () => void;
}) {
  const [aliases, setAliases] = useState<IpAlias[]>([]);
  const [loading, setLoading] = useState(true);
  const [ip, setIp] = useState(initialIp ?? "");
  const [alias, setAlias] = useState("");
  const [remark, setRemark] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [deletingIp, setDeletingIp] = useState<string | null>(null);
  const [confirmDeleteIp, setConfirmDeleteIp] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const didPrefillRef = useRef(false);

  const loadAliases = useCallback(async () => {
    try {
      const res = await api.listAliases();
      setAliases(res.items);
      if (initialIp && !didPrefillRef.current) {
        didPrefillRef.current = true;
        const match = res.items.find((entry) => entry.ip === initialIp);
        if (match) {
          setAlias(match.alias);
          setRemark(match.remark);
        }
      }
      setError(null);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.message} (${err.code})`);
      } else {
        setError("Failed to load IP aliases.");
      }
    } finally {
      setLoading(false);
    }
  }, [initialIp]);

  useEffect(() => {
    void loadAliases();
  }, [loadAliases]);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);

    const trimmedIp = ip.trim();
    const trimmedAlias = alias.trim();

    if (!isValidIpv4(trimmedIp)) {
      setError("Please enter a valid IPv4 address (e.g. 10.88.0.1).");
      return;
    }
    if (!trimmedAlias || trimmedAlias.length > 64) {
      setError("Alias must be between 1 and 64 characters.");
      return;
    }

    setSubmitting(true);
    try {
      await api.upsertAlias({
        ip: trimmedIp,
        alias: trimmedAlias,
        remark: remark.trim(),
      });
      setIp("");
      setAlias("");
      setRemark("");
      await loadAliases();
      onUpdated();
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.message} (${err.code})`);
      } else {
        setError("Failed to save IP alias.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  async function handleDelete(targetIp: string) {
    setDeletingIp(targetIp);
    setError(null);
    try {
      await api.deleteAlias(targetIp);
      setConfirmDeleteIp(null);
      await loadAliases();
      onUpdated();
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.message} (${err.code})`);
      } else {
        setError("Failed to delete IP alias.");
      }
    } finally {
      setDeletingIp(null);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm dark:bg-black/80">
      <div className="flex max-h-[90vh] w-full max-w-2xl flex-col overflow-hidden rounded-xl border border-strong bg-surface shadow-2xl">
        <div className="flex items-center justify-between border-b border-subtle px-5 py-4">
          <div>
            <h3 className="text-base font-semibold text-primary">Custom IP Aliases</h3>
            <p className="mt-0.5 text-xs text-secondary">
              Label non-peer IPs (gateways, LAN servers, external endpoints) for flow auditing.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close IP aliases modal"
            className="rounded-lg p-1 text-muted hover:bg-surface-hover hover:text-primary"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="space-y-5 overflow-y-auto p-5">
          {error && (
            <div className="flex items-center gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-700 dark:text-rose-200">
              <AlertTriangle className="h-4 w-4 shrink-0 text-rose-500 dark:text-rose-400" />
              <span>{error}</span>
            </div>
          )}

          {/* Add / Update Form */}
          <form
            onSubmit={handleSubmit}
            className="space-y-3 rounded-xl border border-subtle bg-surface-subtle p-4"
          >
            <div className="text-xs font-semibold text-primary">Add or Update Alias</div>
            <div className="grid gap-3 sm:grid-cols-3">
              <div>
                <label
                  htmlFor="alias-ip"
                  className="mb-1 block text-[11px] font-medium uppercase tracking-wider text-secondary"
                >
                  IPv4 Address *
                </label>
                <input
                  id="alias-ip"
                  type="text"
                  value={ip}
                  onChange={(e) => setIp(e.target.value)}
                  placeholder="10.88.0.1"
                  className="w-full rounded-lg border border-subtle bg-input px-3 py-1.5 font-mono text-xs text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="alias-name"
                  className="mb-1 block text-[11px] font-medium uppercase tracking-wider text-secondary"
                >
                  Alias *
                </label>
                <input
                  id="alias-name"
                  type="text"
                  value={alias}
                  onChange={(e) => setAlias(e.target.value)}
                  placeholder="wg-server-gateway"
                  className="w-full rounded-lg border border-subtle bg-input px-3 py-1.5 text-xs text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="alias-remark"
                  className="mb-1 block text-[11px] font-medium uppercase tracking-wider text-secondary"
                >
                  Remark
                </label>
                <input
                  id="alias-remark"
                  type="text"
                  value={remark}
                  onChange={(e) => setRemark(e.target.value)}
                  placeholder="Public WireGuard hub"
                  className="w-full rounded-lg border border-subtle bg-input px-3 py-1.5 text-xs text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none"
                />
              </div>
            </div>

            <div className="flex justify-end gap-2">
              {(ip || alias || remark) && (
                <button
                  type="button"
                  onClick={() => {
                    setIp("");
                    setAlias("");
                    setRemark("");
                  }}
                  className="rounded-lg border border-subtle bg-surface px-3 py-1.5 text-xs font-medium text-secondary hover:border-strong hover:bg-surface-hover hover:text-primary"
                >
                  Clear
                </button>
              )}
              <button
                type="submit"
                disabled={submitting}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
              >
                <Plus className="h-3.5 w-3.5" />
                {submitting ? "Saving..." : "Save Alias"}
              </button>
            </div>
          </form>

          {/* Existing Aliases List */}
          <div className="overflow-hidden rounded-xl border border-subtle bg-surface-subtle/50">
            <div className="flex items-center justify-between border-b border-subtle px-4 py-2.5">
              <span className="text-xs font-semibold text-primary">Configured Aliases</span>
              <span className="font-mono text-[11px] text-muted">{aliases.length} entries</span>
            </div>

            {loading ? (
              <div className="py-10 text-center text-xs text-muted">Loading aliases...</div>
            ) : aliases.length === 0 ? (
              <div className="py-10 text-center text-xs text-muted">
                No custom IP aliases configured yet.
              </div>
            ) : (
              <div className="divide-y divide-subtle">
                {aliases.map((entry) => (
                  <div
                    key={entry.ip}
                    className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="rounded border border-subtle bg-surface px-2 py-0.5 font-mono text-[11px] font-semibold text-primary">
                          {entry.ip}
                        </span>
                        <span className="font-semibold text-primary">{entry.alias}</span>
                      </div>
                      {entry.remark && (
                        <p className="mt-1 truncate text-[11px] text-secondary">{entry.remark}</p>
                      )}
                    </div>

                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => {
                          setIp(entry.ip);
                          setAlias(entry.alias);
                          setRemark(entry.remark);
                        }}
                        className="inline-flex items-center gap-1 rounded-lg border border-subtle bg-surface px-2.5 py-1 text-[11px] font-medium text-secondary hover:border-strong hover:bg-surface-hover hover:text-primary"
                      >
                        <Edit3 className="h-3 w-3" />
                        Edit
                      </button>

                      {confirmDeleteIp === entry.ip ? (
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            disabled={deletingIp === entry.ip}
                            onClick={() => void handleDelete(entry.ip)}
                            className="rounded-lg bg-rose-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-rose-500 disabled:opacity-50"
                          >
                            {deletingIp === entry.ip ? "..." : "Confirm"}
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteIp(null)}
                            className="rounded-lg border border-subtle bg-surface px-2 py-1 text-[11px] text-secondary hover:bg-surface-hover hover:text-primary"
                          >
                            Cancel
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteIp(entry.ip)}
                          aria-label={`Delete alias for ${entry.ip}`}
                          className="inline-flex items-center gap-1 rounded-lg border border-subtle bg-surface px-2 py-1 text-[11px] font-medium text-muted transition hover:border-rose-500/40 hover:bg-rose-500/10 hover:text-rose-600 dark:hover:text-rose-400"
                        >
                          <Trash2 className="h-3 w-3" />
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
