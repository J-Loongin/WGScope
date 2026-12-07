import {
  Activity,
  AlertTriangle,
  ArrowDownUp,
  ArrowRight,
  BarChart3,
  ChevronLeft,
  ChevronRight,
  Clock,
  Edit3,
  Layers,
  Network,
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
  FlowTopologyResponse,
  IpAlias,
  PeerWithRuntime,
  TopologyNode,
} from "../api/types.ts";
import { formatBytes, formatDateTime, formatRelativeTime } from "../utils/format.ts";
import { TopologyGraph } from "./TopologyGraph.tsx";

interface FlowsPageProps {
  peerFilter: PeerWithRuntime | null;
  onClearPeerFilter: () => void;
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
      classes: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
      dot: "bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.8)]",
      label: "ebpf",
    };
  }
  if (mode === "mock") {
    return {
      classes: "border-sky-500/30 bg-sky-500/10 text-sky-300",
      dot: "bg-sky-400",
      label: "mock",
    };
  }
  return {
    classes: "border-amber-500/30 bg-amber-500/10 text-amber-300",
    dot: "bg-amber-400",
    label: "unavailable",
  };
}

function protoBadgeClass(proto: string): string {
  const normalized = proto.toUpperCase();
  if (normalized === "TCP") {
    return "border-cyan-500/30 bg-cyan-500/10 text-cyan-300";
  }
  if (normalized === "UDP") {
    return "border-violet-500/30 bg-violet-500/10 text-violet-300";
  }
  if (normalized === "ICMP") {
    return "border-amber-500/30 bg-amber-500/10 text-amber-300";
  }
  return "border-zinc-700 bg-zinc-800/80 text-zinc-300";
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

export function FlowsPage({ peerFilter, onClearPeerFilter }: FlowsPageProps) {
  const [range, setRange] = useState<FlowRange>("1h");
  const [viewMode, setViewMode] = useState<"topology" | "trend">("topology");
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [searchQuery, setSearchQuery] = useState("");
  const [protoFilter, setProtoFilter] = useState<FlowProtoFilter>("all");
  const [portInput, setPortInput] = useState("");
  const [sortBy, setSortBy] = useState<FlowSort>("last_seen");
  const [offset, setOffset] = useState(0);

  const [status, setStatus] = useState<FlowStatusResponse | null>(null);
  const [summary, setSummary] = useState<FlowSummaryResponse | null>(null);
  const [topology, setTopology] = useState<FlowTopologyResponse | null>(null);
  const [selectedTopologyIp, setSelectedTopologyIp] = useState<string | null>(null);
  const [nodeIpFilter, setNodeIpFilter] = useState<TopologyNode | null>(null);
  const [flows, setFlows] = useState<FlowListResponse>({ items: [], total: 0 });
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [aliasesModalOpen, setAliasesModalOpen] = useState(false);
  const flowTableRef = useRef<HTMLDivElement>(null);

  // Reset pagination whenever filters or range change
  useEffect(() => {
    setOffset(0);
  }, [range, searchQuery, protoFilter, portInput, sortBy, peerFilter?.id, nodeIpFilter?.ip]);

  const loadData = useCallback(
    async (isManual = false) => {
      if (isManual) {
        setRefreshing(true);
      }

      const rangeConfig = RANGE_OPTIONS.find((item) => item.value === range) ?? RANGE_OPTIONS[1];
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

      const activePeerId = peerFilter?.id ?? nodeIpFilter?.peer_id ?? undefined;
      const effectiveSearch =
        searchQuery.trim() || (nodeIpFilter && !nodeIpFilter.peer_id ? nodeIpFilter.ip : "");

      try {
        const [flowStatus, flowSummary, flowTopology, flowList] = await Promise.all([
          api.getFlowStatus(),
          api.getFlowsSummary(range),
          api.getFlowsTopology({ range }),
          api.listFlows({
            from: fromIso,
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
        setTopology(flowTopology);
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
    [range, peerFilter?.id, nodeIpFilter, protoFilter, portInput, searchQuery, sortBy, offset],
  );

  function handleFilterFlowsByNode(node: TopologyNode) {
    if (peerFilter) {
      onClearPeerFilter();
    }
    setNodeIpFilter(node);
    setOffset(0);
    flowTableRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  }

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
          <h1 className="text-xl font-semibold tracking-tight text-zinc-100">Traffic</h1>
          <p className="mt-0.5 text-xs text-zinc-400">
            5-tuple eBPF flow telemetry, top talkers, port breakdown, and custom IP aliases.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Range Selector */}
          <div className="flex items-center gap-0.5 rounded-lg border border-zinc-800 bg-zinc-900 p-1">
            {RANGE_OPTIONS.map((opt) => {
              const active = range === opt.value;
              return (
                <button
                  key={opt.value}
                  type="button"
                  onClick={() => setRange(opt.value)}
                  className={`rounded-md px-2.5 py-1 font-mono text-xs font-medium transition ${
                    active
                      ? "bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30"
                      : "text-zinc-400 hover:text-zinc-200"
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
                ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                : "border-zinc-800 bg-zinc-900 text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                autoRefresh ? "animate-pulse bg-emerald-400" : "bg-zinc-600"
              }`}
            />
            Auto 10s
          </button>

          {/* Manual Refresh */}
          <button
            type="button"
            onClick={() => void loadData(true)}
            disabled={refreshing}
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 transition hover:border-zinc-700 hover:bg-zinc-800 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
            Refresh
          </button>

          {/* IP Aliases Modal Trigger */}
          <button
            type="button"
            onClick={() => setAliasesModalOpen(true)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 transition hover:bg-cyan-500/20"
          >
            <Tag className="h-3.5 w-3.5" />
            IP Aliases
          </button>
        </div>
      </div>

      {/* Collector Status Banner */}
      {status && modeStyle && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800 bg-zinc-900/70 px-4 py-3">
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
                    ? "border-cyan-500/30 bg-cyan-500/10 text-cyan-300"
                    : "border-amber-500/30 bg-amber-500/10 text-amber-300"
                }`}
              >
                <Activity className="h-3 w-3" />
                {status.attached
                  ? `Attached (${status.interface})`
                  : `Detached (${status.interface})`}
              </span>

              <span className="inline-flex items-center gap-1.5 rounded-full border border-zinc-800 bg-zinc-950 px-2.5 py-0.5 font-mono text-xs text-zinc-300">
                <Layers className="h-3 w-3 text-zinc-500" />
                {status.active_map_entries} active map{" "}
                {status.active_map_entries === 1 ? "entry" : "entries"}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-zinc-400">
              <span className="inline-flex items-center gap-1">
                <Clock className="h-3 w-3 text-zinc-500" />
                {status.retention_days}d retention
              </span>
              <span className="text-zinc-700">|</span>
              <span>{status.flush_interval_secs}s flush</span>
            </div>
          </div>

          {status.last_error && (
            <div className="flex items-start gap-2.5 rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
              <div>
                <span className="font-semibold text-amber-100">Collector Warning: </span>
                <span className="font-mono">{status.last_error}</span>
              </div>
            </div>
          )}
        </div>
      )}

      {error && (
        <div className="flex items-center gap-2.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {/* View Switcher: Topology | Trend Chart */}
      <div className="flex items-center justify-between gap-3">
        <div className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 p-1">
          <button
            type="button"
            onClick={() => setViewMode("topology")}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
              viewMode === "topology"
                ? "bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <Network className="h-3.5 w-3.5" />
            Topology
          </button>
          <button
            type="button"
            onClick={() => setViewMode("trend")}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
              viewMode === "trend"
                ? "bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <BarChart3 className="h-3.5 w-3.5" />
            Trend Chart
          </button>
        </div>

        {topology && (
          <div className="font-mono text-[11px] text-zinc-500">
            {topology.nodes.length} nodes · {topology.edges.length} edges
          </div>
        )}
      </div>

      {viewMode === "topology" ? (
        <TopologyGraph
          topology={topology}
          range={range}
          loading={loading}
          selectedIp={selectedTopologyIp}
          onSelectIp={setSelectedTopologyIp}
          onFilterFlowsByNode={handleFilterFlowsByNode}
        />
      ) : (
        <TrafficTrendChart summary={summary} range={range} loading={loading} />
      )}

      {/* Top Talkers & Ports Summary Cards */}
      <div className="grid gap-4 lg:grid-cols-3">
        <TopEndpointsCard
          title="Top Sources"
          subtitle="Highest outbound tunnel sources"
          items={summary?.top_sources ?? []}
          accent="cyan"
        />
        <TopEndpointsCard
          title="Top Destinations"
          subtitle="Highest targeted destinations"
          items={summary?.top_destinations ?? []}
          accent="emerald"
        />
        <TopPortsCard items={summary?.top_ports ?? []} />
      </div>

      {/* 5-Tuple Flow Audit Table */}
      <div
        ref={flowTableRef}
        className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/70"
      >
        <div className="space-y-3 border-b border-zinc-800 px-5 py-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <ArrowDownUp className="h-4 w-4 text-emerald-400" />
              <h2 className="text-sm font-semibold text-zinc-100">5-Tuple Flow Audit</h2>
              {peerFilter && (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
                  <span>
                    Peer: <strong className="font-semibold">{peerFilter.alias}</strong>{" "}
                    <span className="font-mono text-[11px] text-emerald-400/90">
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
              {nodeIpFilter && (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 text-xs font-medium text-cyan-300">
                  <span>
                    IP:{" "}
                    <strong className="font-semibold">
                      {nodeIpFilter.alias || nodeIpFilter.ip}
                    </strong>{" "}
                    <span className="font-mono text-[11px] text-cyan-400/90">
                      ({nodeIpFilter.ip})
                    </span>
                  </span>
                  <button
                    type="button"
                    onClick={() => setNodeIpFilter(null)}
                    aria-label="Clear IP filter"
                    className="rounded-full p-0.5 hover:bg-cyan-500/20"
                  >
                    <X className="h-3 w-3" />
                  </button>
                </span>
              )}
            </div>

            <span className="font-mono text-xs text-zinc-400">
              {flows.total} {flows.total === 1 ? "flow" : "flows"}
            </span>
          </div>

          {/* Filter Controls */}
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="relative min-w-[220px] flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search IP, alias, protocol, or port..."
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 py-1.5 pl-8 pr-3 text-xs text-zinc-100 placeholder-zinc-500 focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/40"
              />
            </div>

            {/* Protocol filter */}
            <div className="flex items-center gap-0.5 rounded-lg border border-zinc-800 bg-zinc-950 p-1">
              {PROTO_OPTIONS.map((opt) => {
                const active = protoFilter === opt.value;
                return (
                  <button
                    key={opt.value}
                    type="button"
                    onClick={() => setProtoFilter(opt.value)}
                    className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                      active
                        ? "bg-zinc-800 text-zinc-100 shadow-sm"
                        : "text-zinc-400 hover:text-zinc-200"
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
              className="w-24 rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-100 placeholder-zinc-500 focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/40"
            />

            {/* Sort toggle */}
            <div className="flex items-center gap-0.5 rounded-lg border border-zinc-800 bg-zinc-950 p-1">
              <button
                type="button"
                onClick={() => setSortBy("last_seen")}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                  sortBy === "last_seen"
                    ? "bg-zinc-800 text-zinc-100"
                    : "text-zinc-400 hover:text-zinc-200"
                }`}
              >
                Last Seen
              </button>
              <button
                type="button"
                onClick={() => setSortBy("bytes")}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                  sortBy === "bytes"
                    ? "bg-zinc-800 text-zinc-100"
                    : "text-zinc-400 hover:text-zinc-200"
                }`}
              >
                Top Bytes
              </button>
            </div>
          </div>
        </div>

        {loading && flows.items.length === 0 ? (
          <div className="flex h-48 items-center justify-center text-xs text-zinc-400">
            Loading 5-tuple flow telemetry...
          </div>
        ) : flows.items.length === 0 ? (
          <div className="px-5 py-12 text-center text-xs text-zinc-500">
            No flow records matched the current time window and filters.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-zinc-800 bg-zinc-950/60 text-[11px] uppercase tracking-wider text-zinc-500">
                  <th className="px-4 py-3 font-medium">Source → Destination</th>
                  <th className="px-4 py-3 font-medium">Protocol</th>
                  <th className="px-4 py-3 font-medium">First / Last Seen</th>
                  <th className="px-4 py-3 text-right font-medium">Sent / Recv</th>
                  <th className="px-4 py-3 text-right font-medium">Total</th>
                  <th className="px-4 py-3 text-right font-medium">Packets</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/80">
                {flows.items.map((flow) => (
                  <FlowRow key={flow.id} flow={flow} />
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="flex items-center justify-between border-t border-zinc-800 bg-zinc-950/60 px-5 py-3">
          <span className="font-mono text-xs text-zinc-400">
            Page {currentPage} of {totalPages}
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={offset === 0 || loading}
              onClick={() => setOffset((prev) => Math.max(0, prev - PAGE_SIZE))}
              className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
              Previous
            </button>
            <button
              type="button"
              disabled={offset + PAGE_SIZE >= flows.total || loading}
              onClick={() => setOffset((prev) => prev + PAGE_SIZE)}
              className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:cursor-not-allowed disabled:opacity-40"
            >
              Next
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>

      {aliasesModalOpen && (
        <IpAliasesModal
          onClose={() => setAliasesModalOpen(false)}
          onUpdated={() => void loadData(false)}
        />
      )}
    </div>
  );
}

function FlowRow({ flow }: { flow: FlowRecord }) {
  const totalPackets = flow.packets_sent + flow.packets_recv;
  return (
    <tr className="hover:bg-zinc-900/90">
      <td className="px-4 py-3">
        <div className="flex flex-wrap items-center gap-2">
          {/* Source */}
          <div className="min-w-0">
            <div className="text-xs font-semibold text-zinc-100">
              {flow.src_alias_snapshot || "Unaliased"}
            </div>
            <div className="font-mono text-[11px] text-cyan-300">
              {flow.src_ip}:{flow.src_port}
            </div>
          </div>

          <ArrowRight className="h-3.5 w-3.5 shrink-0 text-zinc-500" />

          {/* Destination */}
          <div className="min-w-0">
            <div className="text-xs font-semibold text-zinc-100">
              {flow.dst_alias_snapshot || "Unaliased"}
            </div>
            <div className="font-mono text-[11px] text-emerald-400">
              {flow.dst_ip}:{flow.dst_port}
            </div>
          </div>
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
          className="font-mono text-xs text-zinc-200"
          title={`Last seen: ${formatDateTime(flow.last_seen_at)}`}
        >
          {formatRelativeTime(flow.last_seen_at)}
        </div>
        <div className="font-mono text-[10px] text-zinc-500">
          {formatDateTime(flow.first_seen_at)} → {formatDateTime(flow.last_seen_at)}
        </div>
      </td>

      <td className="whitespace-nowrap px-4 py-3 text-right font-mono text-[11px]">
        <div className="text-cyan-400">↑ {formatBytes(flow.bytes_sent)}</div>
        <div className="text-emerald-400">↓ {formatBytes(flow.bytes_recv)}</div>
      </td>

      <td className="whitespace-nowrap px-4 py-3 text-right font-mono text-xs font-semibold text-zinc-100">
        {formatBytes(flow.total_bytes)}
      </td>

      <td className="whitespace-nowrap px-4 py-3 text-right font-mono text-[11px] text-zinc-300">
        <div>{totalPackets.toLocaleString()}</div>
        <div className="text-[10px] text-zinc-500">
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

  return (
    <div className="rounded-xl border border-zinc-800 bg-zinc-900/70 p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-zinc-100">Traffic Trend ({range})</h2>
          <p className="mt-0.5 text-[11px] text-zinc-400">
            Stacked Sent vs Received bytes across 1-minute / aggregated buckets
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-4 text-xs">
          <div className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-cyan-400" />
            <span className="text-zinc-400">Sent:</span>
            <span className="font-mono font-semibold text-cyan-300">
              {formatBytes(summary?.total_bytes_sent ?? 0)}
            </span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-emerald-400" />
            <span className="text-zinc-400">Recv:</span>
            <span className="font-mono font-semibold text-emerald-300">
              {formatBytes(summary?.total_bytes_recv ?? 0)}
            </span>
          </div>
          <div className="font-mono text-zinc-400">
            {(summary?.total_flows ?? 0).toLocaleString()} flows
          </div>
        </div>
      </div>

      {loading && points.length === 0 ? (
        <div className="flex h-52 items-center justify-center text-xs text-zinc-500">
          Loading traffic timeseries...
        </div>
      ) : points.length === 0 ? (
        <div className="flex h-52 items-center justify-center rounded-lg border border-dashed border-zinc-800 bg-zinc-950/50 text-xs text-zinc-500">
          No traffic buckets recorded in this window.
        </div>
      ) : (
        <div className="relative">
          <svg
            viewBox={`0 0 ${width} ${height}`}
            className="h-56 w-full overflow-visible select-none"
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
                  stroke="#27272a"
                  strokeDasharray={tick.ratio === 0 ? undefined : "3 3"}
                  strokeWidth={1}
                />
                <text
                  x={pad.left - 8}
                  y={tick.y + 3}
                  textAnchor="end"
                  className="fill-zinc-500 font-mono text-[10px]"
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
                      fill="rgba(255,255,255,0.04)"
                    />
                  )}

                  {adjustedRecvH > 0 && (
                    <rect
                      x={xBar}
                      y={yRecv}
                      width={barWidth}
                      height={adjustedRecvH}
                      rx={adjustedSentH > 0 ? 0 : 2}
                      fill={isHovered ? "#34d399" : "#10b981"}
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
                      fill={isHovered ? "#22d3ee" : "#06b6d4"}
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
                  className="fill-zinc-500 font-mono text-[10px]"
                >
                  {formatBucketLabel(pt.bucket, range)}
                </text>
              );
            })}
          </svg>

          {/* Floating Tooltip */}
          {hoveredPoint && hoveredIdx !== null && (
            <div
              className="pointer-events-none absolute top-2 z-10 w-52 rounded-lg border border-zinc-700 bg-zinc-950/95 p-2.5 text-[11px] shadow-xl backdrop-blur"
              style={{
                left:
                  hoveredIdx > points.length * 0.65
                    ? undefined
                    : `${Math.min(72, Math.max(8, ((hoveredIdx + 0.5) / points.length) * 86))}%`,
                right: hoveredIdx > points.length * 0.65 ? "12px" : undefined,
              }}
            >
              <div className="mb-1.5 border-b border-zinc-800 pb-1 font-mono text-[10px] text-zinc-400">
                {formatDateTime(hoveredPoint.bucket)}
              </div>
              <div className="space-y-1 font-mono">
                <div className="flex justify-between">
                  <span className="text-cyan-400">Sent</span>
                  <span className="text-zinc-100">{formatBytes(hoveredPoint.bytes_sent)}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-emerald-400">Recv</span>
                  <span className="text-zinc-100">{formatBytes(hoveredPoint.bytes_recv)}</span>
                </div>
                <div className="flex justify-between border-t border-zinc-800/80 pt-1">
                  <span className="text-zinc-400">Flows</span>
                  <span className="text-zinc-200">{hoveredPoint.flows}</span>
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
}: {
  title: string;
  subtitle: string;
  items: FlowSummaryResponse["top_sources"];
  accent: "cyan" | "emerald";
}) {
  const maxBytes = items.reduce((max, item) => Math.max(max, item.total_bytes), 0);

  return (
    <div className="rounded-xl border border-zinc-800 bg-zinc-900/70 p-4">
      <div className="mb-3 flex items-center justify-between">
        <div>
          <h3 className="text-sm font-semibold text-zinc-100">{title}</h3>
          <p className="text-[11px] text-zinc-500">{subtitle}</p>
        </div>
        <Server className={`h-4 w-4 ${accent === "cyan" ? "text-cyan-400" : "text-emerald-400"}`} />
      </div>

      {items.length === 0 ? (
        <div className="py-8 text-center text-xs text-zinc-500">No endpoint activity recorded.</div>
      ) : (
        <div className="space-y-2.5">
          {items.slice(0, 5).map((item) => {
            const pct =
              maxBytes > 0 ? Math.max(4, Math.round((item.total_bytes / maxBytes) * 100)) : 0;
            return (
              <div
                key={item.ip}
                className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 px-3 py-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="truncate text-xs font-semibold text-zinc-100">
                      {item.alias || "Unaliased"}
                    </div>
                    <div className="font-mono text-[11px] text-zinc-400">{item.ip}</div>
                  </div>
                  <div className="shrink-0 text-right">
                    <div className="font-mono text-xs font-semibold text-zinc-100">
                      {formatBytes(item.total_bytes)}
                    </div>
                    <div className="font-mono text-[10px] text-zinc-500">
                      {item.flows} {item.flows === 1 ? "flow" : "flows"}
                    </div>
                  </div>
                </div>
                <div className="mt-2 h-1 w-full overflow-hidden rounded-full bg-zinc-800">
                  <div
                    className={`h-full rounded-full ${
                      accent === "cyan" ? "bg-cyan-500" : "bg-emerald-500"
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
    <div className="rounded-xl border border-zinc-800 bg-zinc-900/70 p-4">
      <div className="mb-3 flex items-center justify-between">
        <div>
          <h3 className="text-sm font-semibold text-zinc-100">Top Ports / Services</h3>
          <p className="text-[11px] text-zinc-500">Dominant L4 protocols and ports</p>
        </div>
        <Layers className="h-4 w-4 text-violet-400" />
      </div>

      {items.length === 0 ? (
        <div className="py-8 text-center text-xs text-zinc-500">No port breakdown recorded.</div>
      ) : (
        <div className="space-y-2.5">
          {items.slice(0, 5).map((item) => {
            const pct =
              maxBytes > 0 ? Math.max(4, Math.round((item.total_bytes / maxBytes) * 100)) : 0;
            const service = WELL_KNOWN_PORTS[item.port];
            return (
              <div
                key={`${item.proto}:${item.port}`}
                className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 px-3 py-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span
                      className={`rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${protoBadgeClass(item.proto)}`}
                    >
                      {item.proto}:{item.port}
                    </span>
                    {service && (
                      <span className="font-mono text-[11px] text-zinc-400">{service}</span>
                    )}
                  </div>
                  <div className="shrink-0 text-right">
                    <div className="font-mono text-xs font-semibold text-zinc-100">
                      {formatBytes(item.total_bytes)}
                    </div>
                    <div className="font-mono text-[10px] text-zinc-500">
                      {item.flows} {item.flows === 1 ? "flow" : "flows"}
                    </div>
                  </div>
                </div>
                <div className="mt-2 h-1 w-full overflow-hidden rounded-full bg-zinc-800">
                  <div className="h-full rounded-full bg-violet-500" style={{ width: `${pct}%` }} />
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

function IpAliasesModal({ onClose, onUpdated }: { onClose: () => void; onUpdated: () => void }) {
  const [aliases, setAliases] = useState<IpAlias[]>([]);
  const [loading, setLoading] = useState(true);
  const [ip, setIp] = useState("");
  const [alias, setAlias] = useState("");
  const [remark, setRemark] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [deletingIp, setDeletingIp] = useState<string | null>(null);
  const [confirmDeleteIp, setConfirmDeleteIp] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadAliases = useCallback(async () => {
    try {
      const res = await api.listAliases();
      setAliases(res.items);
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
  }, []);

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
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm">
      <div className="flex max-h-[90vh] w-full max-w-2xl flex-col overflow-hidden rounded-xl border border-zinc-700 bg-zinc-900 shadow-2xl">
        <div className="flex items-center justify-between border-b border-zinc-800 px-5 py-4">
          <div>
            <h3 className="text-base font-semibold text-zinc-100">Custom IP Aliases</h3>
            <p className="mt-0.5 text-xs text-zinc-400">
              Label non-peer IPs (gateways, LAN servers, external endpoints) for flow auditing.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close IP aliases modal"
            className="rounded-lg p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="space-y-5 overflow-y-auto p-5">
          {error && (
            <div className="flex items-center gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-200">
              <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
              <span>{error}</span>
            </div>
          )}

          {/* Add / Update Form */}
          <form
            onSubmit={handleSubmit}
            className="space-y-3 rounded-xl border border-zinc-800 bg-zinc-950/70 p-4"
          >
            <div className="text-xs font-semibold text-zinc-200">Add or Update Alias</div>
            <div className="grid gap-3 sm:grid-cols-3">
              <div>
                <label
                  htmlFor="alias-ip"
                  className="mb-1 block text-[11px] font-medium uppercase tracking-wider text-zinc-500"
                >
                  IPv4 Address *
                </label>
                <input
                  id="alias-ip"
                  type="text"
                  value={ip}
                  onChange={(e) => setIp(e.target.value)}
                  placeholder="10.88.0.1"
                  className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 font-mono text-xs text-zinc-100 placeholder-zinc-600 focus:border-emerald-500/60 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="alias-name"
                  className="mb-1 block text-[11px] font-medium uppercase tracking-wider text-zinc-500"
                >
                  Alias *
                </label>
                <input
                  id="alias-name"
                  type="text"
                  value={alias}
                  onChange={(e) => setAlias(e.target.value)}
                  placeholder="wg-server-gateway"
                  className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-100 placeholder-zinc-600 focus:border-emerald-500/60 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="alias-remark"
                  className="mb-1 block text-[11px] font-medium uppercase tracking-wider text-zinc-500"
                >
                  Remark
                </label>
                <input
                  id="alias-remark"
                  type="text"
                  value={remark}
                  onChange={(e) => setRemark(e.target.value)}
                  placeholder="Public WireGuard hub"
                  className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-100 placeholder-zinc-600 focus:border-emerald-500/60 focus:outline-none"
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
                  className="rounded-lg border border-zinc-700 bg-zinc-800 px-3 py-1.5 text-xs font-medium text-zinc-300 hover:bg-zinc-700"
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
          <div className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-950/50">
            <div className="flex items-center justify-between border-b border-zinc-800 px-4 py-2.5">
              <span className="text-xs font-semibold text-zinc-300">Configured Aliases</span>
              <span className="font-mono text-[11px] text-zinc-500">{aliases.length} entries</span>
            </div>

            {loading ? (
              <div className="py-10 text-center text-xs text-zinc-500">Loading aliases...</div>
            ) : aliases.length === 0 ? (
              <div className="py-10 text-center text-xs text-zinc-500">
                No custom IP aliases configured yet.
              </div>
            ) : (
              <div className="divide-y divide-zinc-800/80">
                {aliases.map((entry) => (
                  <div
                    key={entry.ip}
                    className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="rounded border border-emerald-500/30 bg-zinc-900 px-2 py-0.5 font-mono text-[11px] font-semibold text-emerald-400">
                          {entry.ip}
                        </span>
                        <span className="font-semibold text-zinc-100">{entry.alias}</span>
                      </div>
                      {entry.remark && (
                        <p className="mt-1 truncate text-[11px] text-zinc-400">{entry.remark}</p>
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
                        className="inline-flex items-center gap-1 rounded-lg border border-zinc-700 bg-zinc-800 px-2.5 py-1 text-[11px] font-medium text-zinc-200 hover:bg-zinc-700"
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
                            className="rounded-lg border border-zinc-700 bg-zinc-800 px-2 py-1 text-[11px] text-zinc-300 hover:bg-zinc-700"
                          >
                            Cancel
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteIp(entry.ip)}
                          aria-label={`Delete alias for ${entry.ip}`}
                          className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2 py-1 text-[11px] font-medium text-rose-300 hover:bg-rose-500/20"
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
