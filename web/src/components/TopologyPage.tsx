import {
  Activity,
  AlertTriangle,
  ArrowDownUp,
  ArrowRight,
  Clock,
  Filter,
  Globe,
  Layers,
  Network,
  Radio,
  RefreshCw,
  Server,
  Share2,
  Users,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { ApiError, api } from "../api/client.ts";
import type {
  FlowCollectorMode,
  FlowRange,
  FlowStatusResponse,
  FlowTopologyResponse,
  TopologyEdge,
  TopologyNode,
} from "../api/types.ts";
import { formatBytes } from "../utils/format.ts";
import { TopologyGraph } from "./TopologyGraph.tsx";

interface TopologyPageProps {
  onViewFlowsForNode: (node: TopologyNode) => void;
  onViewFlowsForEdge: (edge: TopologyEdge) => void;
}

const RANGE_OPTIONS: { value: FlowRange; label: string }[] = [
  { value: "15m", label: "15m" },
  { value: "1h", label: "1h" },
  { value: "6h", label: "6h" },
  { value: "24h", label: "24h" },
  { value: "7d", label: "7d" },
];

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

function nodeStatusBadge(node: TopologyNode): {
  classes: string;
  label: string;
} {
  if (node.role === "hub") {
    return {
      classes: "border-cyan-500/30 bg-cyan-500/10 text-cyan-300",
      label: "Hub",
    };
  }
  if (node.role === "external") {
    return {
      classes: "border-violet-500/30 bg-violet-500/10 text-violet-300",
      label: "External",
    };
  }
  if (!node.enabled) {
    return {
      classes: "border-amber-500/30 bg-amber-500/10 text-amber-300",
      label: "Disabled",
    };
  }
  if (node.online) {
    return {
      classes: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
      label: "Online",
    };
  }
  return {
    classes: "border-zinc-700 bg-zinc-800/80 text-zinc-300",
    label: "Offline",
  };
}

function NodeRoleIcon({ node }: { node: TopologyNode }) {
  if (node.role === "hub") {
    return <Server className="h-4 w-4 text-cyan-400" />;
  }
  if (node.role === "peer") {
    return (
      <Radio
        className={`h-4 w-4 ${
          !node.enabled ? "text-amber-400" : node.online ? "text-emerald-400" : "text-zinc-400"
        }`}
      />
    );
  }
  return <Globe className="h-4 w-4 text-violet-400" />;
}

export function TopologyPage({ onViewFlowsForNode, onViewFlowsForEdge }: TopologyPageProps) {
  const [range, setRange] = useState<FlowRange>("1h");
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [selectedIp, setSelectedIp] = useState<string | null>(null);
  const [selectedEdgeKey, setSelectedEdgeKey] = useState<string | null>(null);
  const [status, setStatus] = useState<FlowStatusResponse | null>(null);
  const [topology, setTopology] = useState<FlowTopologyResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(
    async (isManual = false) => {
      if (isManual) {
        setRefreshing(true);
      }
      try {
        const [flowStatus, flowTopology] = await Promise.all([
          api.getFlowStatus(),
          api.getFlowsTopology({ range }),
        ]);
        setStatus(flowStatus);
        setTopology(flowTopology);
        setError(null);
      } catch (err) {
        if (err instanceof ApiError) {
          setError(`${err.message} (${err.code})`);
        } else {
          setError("Failed to fetch traffic topology.");
        }
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [range],
  );

  useEffect(() => {
    void loadData(false);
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

  const nodes = topology?.nodes ?? [];
  const edges = topology?.edges ?? [];

  const summary = useMemo(() => {
    const hubCount = nodes.filter((n) => n.role === "hub").length;
    const peers = nodes.filter((n) => n.role === "peer");
    const onlinePeers = peers.filter((n) => n.enabled && n.online).length;
    const externalCount = nodes.filter((n) => n.role === "external").length;

    let observedBytes = 0;
    let observedSent = 0;
    let observedRecv = 0;
    let totalFlows = 0;
    for (const edge of edges) {
      observedBytes += edge.total_bytes;
      observedSent += edge.bytes_sent;
      observedRecv += edge.bytes_recv;
      totalFlows += edge.flow_count;
    }

    return {
      hubCount,
      peerCount: peers.length,
      onlinePeers,
      externalCount,
      observedBytes,
      observedSent,
      observedRecv,
      totalFlows,
    };
  }, [nodes, edges]);

  const nodeMap = useMemo(() => {
    const map = new Map<string, TopologyNode>();
    for (const node of nodes) {
      map.set(node.ip, node);
    }
    return map;
  }, [nodes]);

  const sortedNodes = useMemo(() => {
    const rank = (role: TopologyNode["role"]) => (role === "hub" ? 0 : role === "peer" ? 1 : 2);
    return [...nodes].sort((a, b) => {
      const roleDiff = rank(a.role) - rank(b.role);
      if (roleDiff !== 0) return roleDiff;
      return b.total_bytes - a.total_bytes;
    });
  }, [nodes]);

  const topEdges = useMemo(
    () => [...edges].sort((a, b) => b.total_bytes - a.total_bytes).slice(0, 5),
    [edges],
  );

  const selectedNode = selectedIp ? (nodeMap.get(selectedIp) ?? null) : null;
  const selectedEdge = selectedEdgeKey
    ? (edges.find((e) => `${e.src_ip}->${e.dst_ip}` === selectedEdgeKey) ?? null)
    : null;

  const connectedEdges = useMemo(() => {
    if (!selectedNode) return [];
    return edges
      .filter((e) => e.src_ip === selectedNode.ip || e.dst_ip === selectedNode.ip)
      .sort((a, b) => b.total_bytes - a.total_bytes);
  }, [edges, selectedNode]);

  const modeStyle = status ? modeBadgeStyle(status.mode) : null;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-zinc-100">Topology</h1>
          <p className="mt-0.5 text-xs text-zinc-400">
            Interactive WireGuard hub-and-spoke traffic map with node &amp; link inspection.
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
        </div>
      </div>

      {/* Collector Status Strip */}
      {status && modeStyle && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800 bg-zinc-900/70 px-4 py-2.5">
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

      {/* Summary KPI Row */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/70 p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">Total Nodes</span>
            <Network className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold text-zinc-100">{nodes.length}</div>
          <div className="mt-1 font-mono text-[11px] text-zinc-500">
            {summary.hubCount} hub · {summary.peerCount} peers · {summary.externalCount} external
          </div>
        </div>

        <div className="rounded-xl border border-zinc-800 bg-zinc-900/70 p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">Online Peers</span>
            <Users className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold text-emerald-400">
            {summary.onlinePeers}
            <span className="text-sm font-normal text-zinc-500"> / {summary.peerCount}</span>
          </div>
          <div className="mt-1 text-[11px] text-zinc-500">Active WireGuard peers</div>
        </div>

        <div className="rounded-xl border border-zinc-800 bg-zinc-900/70 p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">Active Links</span>
            <Share2 className="h-4 w-4 text-sky-400" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold text-zinc-100">{edges.length}</div>
          <div className="mt-1 font-mono text-[11px] text-zinc-500">
            {summary.totalFlows.toLocaleString()} {summary.totalFlows === 1 ? "flow" : "flows"} in{" "}
            {range}
          </div>
        </div>

        <div className="rounded-xl border border-zinc-800 bg-zinc-900/70 p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">Observed Traffic</span>
            <ArrowDownUp className="h-4 w-4 text-zinc-500" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold text-zinc-100">
            {formatBytes(summary.observedBytes)}
          </div>
          <div className="mt-1 font-mono text-[11px] text-zinc-400">
            <span className="text-cyan-400">↑ {formatBytes(summary.observedSent)}</span> /{" "}
            <span className="text-emerald-400">↓ {formatBytes(summary.observedRecv)}</span>
          </div>
        </div>
      </div>

      {/* Main Workspace: Spacious Canvas + Right-hand Inspector Panel */}
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_340px]">
        <TopologyGraph
          topology={topology}
          range={range}
          loading={loading}
          selectedIp={selectedIp}
          selectedEdgeKey={selectedEdgeKey}
          onSelectIp={setSelectedIp}
          onSelectEdge={setSelectedEdgeKey}
        />

        {/* Right-Hand Inspector Panel */}
        <aside className="flex flex-col rounded-xl border border-zinc-800 bg-zinc-900/70 p-5">
          {selectedNode ? (
            <NodeInspector
              node={selectedNode}
              connectedEdges={connectedEdges}
              onClear={() => setSelectedIp(null)}
              onSelectEdge={(edgeKey) => {
                setSelectedIp(null);
                setSelectedEdgeKey(edgeKey);
              }}
              onSelectNode={(ip) => {
                setSelectedEdgeKey(null);
                setSelectedIp(ip);
              }}
              onInspectFlows={() => onViewFlowsForNode(selectedNode)}
            />
          ) : selectedEdge ? (
            <EdgeInspector
              edge={selectedEdge}
              srcNode={nodeMap.get(selectedEdge.src_ip) ?? null}
              dstNode={nodeMap.get(selectedEdge.dst_ip) ?? null}
              onClear={() => setSelectedEdgeKey(null)}
              onSelectNode={(ip) => {
                setSelectedEdgeKey(null);
                setSelectedIp(ip);
              }}
              onInspectFlows={() => onViewFlowsForEdge(selectedEdge)}
            />
          ) : (
            <DefaultInspector
              nodes={sortedNodes}
              topEdges={topEdges}
              loading={loading}
              onSelectNode={(ip) => {
                setSelectedEdgeKey(null);
                setSelectedIp(ip);
              }}
              onSelectEdge={(edgeKey) => {
                setSelectedIp(null);
                setSelectedEdgeKey(edgeKey);
              }}
            />
          )}
        </aside>
      </div>
    </div>
  );
}

function NodeInspector({
  node,
  connectedEdges,
  onClear,
  onSelectEdge,
  onSelectNode,
  onInspectFlows,
}: {
  node: TopologyNode;
  connectedEdges: TopologyEdge[];
  onClear: () => void;
  onSelectEdge: (edgeKey: string) => void;
  onSelectNode: (ip: string) => void;
  onInspectFlows: () => void;
}) {
  const badge = nodeStatusBadge(node);

  return (
    <div className="flex h-full flex-col gap-4">
      <div className="flex items-start justify-between gap-2 border-b border-zinc-800 pb-3">
        <div className="flex min-w-0 items-start gap-2.5">
          <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-zinc-800 bg-zinc-950">
            <NodeRoleIcon node={node} />
          </div>
          <div className="min-w-0">
            <div className="truncate text-sm font-semibold text-zinc-100">
              {node.alias || node.ip}
            </div>
            <div className="mt-1 flex flex-wrap items-center gap-1.5">
              <span className="rounded border border-zinc-700 bg-zinc-950 px-1.5 py-0.5 font-mono text-[11px] text-emerald-400">
                {node.ip}
              </span>
              <span
                className={`rounded-full border px-2 py-0.5 text-[10px] font-medium ${badge.classes}`}
              >
                {badge.label}
              </span>
            </div>
          </div>
        </div>

        <button
          type="button"
          onClick={onClear}
          aria-label="Clear node selection"
          className="rounded-lg border border-zinc-800 bg-zinc-950 p-1.5 text-zinc-400 transition hover:bg-zinc-800 hover:text-zinc-200"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      </div>

      {/* Metrics Grid */}
      <div className="grid grid-cols-2 gap-2.5">
        <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/70 p-2.5">
          <div className="text-[10px] uppercase tracking-wider text-zinc-500">Sent</div>
          <div className="mt-0.5 font-mono text-sm font-semibold text-cyan-400">
            {formatBytes(node.bytes_sent)}
          </div>
        </div>
        <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/70 p-2.5">
          <div className="text-[10px] uppercase tracking-wider text-zinc-500">Recv</div>
          <div className="mt-0.5 font-mono text-sm font-semibold text-emerald-400">
            {formatBytes(node.bytes_recv)}
          </div>
        </div>
        <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/70 p-2.5">
          <div className="text-[10px] uppercase tracking-wider text-zinc-500">Total</div>
          <div className="mt-0.5 font-mono text-sm font-semibold text-zinc-100">
            {formatBytes(node.total_bytes)}
          </div>
        </div>
        <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/70 p-2.5">
          <div className="text-[10px] uppercase tracking-wider text-zinc-500">Flows</div>
          <div className="mt-0.5 font-mono text-sm font-semibold text-zinc-200">
            {node.flow_count.toLocaleString()}
          </div>
        </div>
      </div>

      {/* Connected Links */}
      <div className="min-h-0 flex-1 space-y-2">
        <div className="flex items-center justify-between">
          <h3 className="text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
            Connected Links
          </h3>
          <span className="font-mono text-[11px] text-zinc-500">{connectedEdges.length}</span>
        </div>

        {connectedEdges.length === 0 ? (
          <div className="rounded-lg border border-dashed border-zinc-800 bg-zinc-950/40 px-3 py-5 text-center text-xs text-zinc-500">
            No active traffic links in this time window.
          </div>
        ) : (
          <div className="max-h-60 space-y-1.5 overflow-y-auto pr-0.5">
            {connectedEdges.map((edge) => {
              const isOutbound = edge.src_ip === node.ip;
              const counterpartIp = isOutbound ? edge.dst_ip : edge.src_ip;
              const counterpartAlias = isOutbound ? edge.dst_alias : edge.src_alias;
              const edgeKey = `${edge.src_ip}->${edge.dst_ip}`;
              return (
                <div
                  key={edgeKey}
                  className="rounded-lg border border-zinc-800/90 bg-zinc-950/70 p-2.5 transition hover:border-zinc-700"
                >
                  <div className="flex items-center justify-between gap-2">
                    <button
                      type="button"
                      onClick={() => onSelectEdge(edgeKey)}
                      className="min-w-0 text-left text-xs font-medium text-zinc-200 hover:text-emerald-300"
                    >
                      <span className="mr-1.5 font-mono text-[11px] text-cyan-400">
                        {isOutbound ? "→" : "←"}
                      </span>
                      <span className="truncate">{counterpartAlias || counterpartIp}</span>
                    </button>
                    <span className="shrink-0 font-mono text-[11px] font-semibold text-zinc-100">
                      {formatBytes(edge.total_bytes)}
                    </span>
                  </div>
                  <div className="mt-1 flex items-center justify-between gap-2 text-[10px]">
                    <button
                      type="button"
                      onClick={() => onSelectNode(counterpartIp)}
                      className="font-mono text-zinc-500 hover:text-zinc-300"
                    >
                      {counterpartIp}
                    </button>
                    <span className="font-mono text-zinc-500">
                      {edge.flow_count} {edge.flow_count === 1 ? "flow" : "flows"}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      <button
        type="button"
        onClick={onInspectFlows}
        className="mt-auto inline-flex w-full items-center justify-center gap-2 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500"
      >
        <Filter className="h-3.5 w-3.5" />
        Inspect 5-Tuple Flows
      </button>
    </div>
  );
}

function EdgeInspector({
  edge,
  srcNode,
  dstNode,
  onClear,
  onSelectNode,
  onInspectFlows,
}: {
  edge: TopologyEdge;
  srcNode: TopologyNode | null;
  dstNode: TopologyNode | null;
  onClear: () => void;
  onSelectNode: (ip: string) => void;
  onInspectFlows: () => void;
}) {
  return (
    <div className="flex h-full flex-col gap-4">
      <div className="flex items-start justify-between gap-2 border-b border-zinc-800 pb-3">
        <div className="min-w-0">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-emerald-400">
            Active Traffic Link
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-1.5 text-sm font-semibold text-zinc-100">
            <span className="truncate">{edge.src_alias || edge.src_ip}</span>
            <ArrowRight className="h-3.5 w-3.5 shrink-0 text-zinc-500" />
            <span className="truncate">{edge.dst_alias || edge.dst_ip}</span>
          </div>
          <div className="mt-1 font-mono text-[11px] text-zinc-400">
            {edge.src_ip} → {edge.dst_ip}
          </div>
        </div>

        <button
          type="button"
          onClick={onClear}
          aria-label="Clear link selection"
          className="rounded-lg border border-zinc-800 bg-zinc-950 p-1.5 text-zinc-400 transition hover:bg-zinc-800 hover:text-zinc-200"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      </div>

      {/* Metrics */}
      <div className="grid grid-cols-2 gap-2.5">
        <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/70 p-2.5">
          <div className="text-[10px] uppercase tracking-wider text-zinc-500">Sent</div>
          <div className="mt-0.5 font-mono text-sm font-semibold text-cyan-400">
            {formatBytes(edge.bytes_sent)}
          </div>
        </div>
        <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/70 p-2.5">
          <div className="text-[10px] uppercase tracking-wider text-zinc-500">Recv</div>
          <div className="mt-0.5 font-mono text-sm font-semibold text-emerald-400">
            {formatBytes(edge.bytes_recv)}
          </div>
        </div>
        <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/70 p-2.5">
          <div className="text-[10px] uppercase tracking-wider text-zinc-500">Total</div>
          <div className="mt-0.5 font-mono text-sm font-semibold text-zinc-100">
            {formatBytes(edge.total_bytes)}
          </div>
        </div>
        <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/70 p-2.5">
          <div className="text-[10px] uppercase tracking-wider text-zinc-500">Flows</div>
          <div className="mt-0.5 font-mono text-sm font-semibold text-zinc-200">
            {edge.flow_count.toLocaleString()}
          </div>
        </div>
      </div>

      {/* Protocols */}
      <div className="space-y-2">
        <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
          Protocols Observed
        </div>
        {edge.protocols.length === 0 ? (
          <div className="text-xs text-zinc-500">No protocol tags recorded.</div>
        ) : (
          <div className="flex flex-wrap gap-1.5">
            {edge.protocols.map((proto) => (
              <span
                key={proto}
                className="rounded border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[11px] text-cyan-300"
              >
                {proto}
              </span>
            ))}
          </div>
        )}
      </div>

      {/* Quick Endpoint Jump */}
      <div className="space-y-2">
        <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
          Endpoints
        </div>
        <div className="grid grid-cols-2 gap-2">
          <button
            type="button"
            disabled={!srcNode}
            onClick={() => onSelectNode(edge.src_ip)}
            className="rounded-lg border border-zinc-800 bg-zinc-950/70 px-2.5 py-2 text-left transition hover:border-zinc-700 disabled:opacity-50"
          >
            <div className="text-[10px] uppercase text-zinc-500">Source</div>
            <div className="truncate text-xs font-medium text-zinc-200">
              {edge.src_alias || edge.src_ip}
            </div>
            <div className="truncate font-mono text-[10px] text-cyan-400">{edge.src_ip}</div>
          </button>

          <button
            type="button"
            disabled={!dstNode}
            onClick={() => onSelectNode(edge.dst_ip)}
            className="rounded-lg border border-zinc-800 bg-zinc-950/70 px-2.5 py-2 text-left transition hover:border-zinc-700 disabled:opacity-50"
          >
            <div className="text-[10px] uppercase text-zinc-500">Destination</div>
            <div className="truncate text-xs font-medium text-zinc-200">
              {edge.dst_alias || edge.dst_ip}
            </div>
            <div className="truncate font-mono text-[10px] text-emerald-400">{edge.dst_ip}</div>
          </button>
        </div>
      </div>

      <button
        type="button"
        onClick={onInspectFlows}
        className="mt-auto inline-flex w-full items-center justify-center gap-2 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500"
      >
        <Filter className="h-3.5 w-3.5" />
        Inspect Link Flows
      </button>
    </div>
  );
}

function DefaultInspector({
  nodes,
  topEdges,
  loading,
  onSelectNode,
  onSelectEdge,
}: {
  nodes: TopologyNode[];
  topEdges: TopologyEdge[];
  loading: boolean;
  onSelectNode: (ip: string) => void;
  onSelectEdge: (edgeKey: string) => void;
}) {
  return (
    <div className="flex h-full flex-col gap-5">
      <div className="border-b border-zinc-800 pb-3">
        <h2 className="text-sm font-semibold text-zinc-100">Inspector</h2>
        <p className="mt-0.5 text-[11px] text-zinc-400">
          Select a node or traffic link on the canvas, or pick one below to inspect details.
        </p>
      </div>

      {loading && nodes.length === 0 ? (
        <div className="flex flex-1 items-center justify-center text-xs text-zinc-500">
          Loading topology index...
        </div>
      ) : (
        <>
          {/* Clickable Nodes List */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <h3 className="text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
                Nodes
              </h3>
              <span className="font-mono text-[11px] text-zinc-500">{nodes.length}</span>
            </div>

            {nodes.length === 0 ? (
              <div className="rounded-lg border border-dashed border-zinc-800 bg-zinc-950/40 px-3 py-4 text-center text-xs text-zinc-500">
                No nodes recorded yet.
              </div>
            ) : (
              <div className="max-h-56 space-y-1.5 overflow-y-auto pr-0.5">
                {nodes.map((node) => {
                  const badge = nodeStatusBadge(node);
                  return (
                    <button
                      key={node.ip}
                      type="button"
                      onClick={() => onSelectNode(node.ip)}
                      className="flex w-full items-center justify-between gap-2 rounded-lg border border-zinc-800/80 bg-zinc-950/70 px-2.5 py-2 text-left transition hover:border-emerald-500/40 hover:bg-zinc-900"
                    >
                      <div className="flex min-w-0 items-center gap-2">
                        <NodeRoleIcon node={node} />
                        <div className="min-w-0">
                          <div className="truncate text-xs font-medium text-zinc-100">
                            {node.alias || node.ip}
                          </div>
                          <div className="font-mono text-[10px] text-zinc-500">{node.ip}</div>
                        </div>
                      </div>
                      <div className="shrink-0 text-right">
                        <div className="font-mono text-[11px] font-semibold text-zinc-200">
                          {formatBytes(node.total_bytes)}
                        </div>
                        <span
                          className={`inline-block rounded-full border px-1.5 py-0 text-[9px] font-medium ${badge.classes}`}
                        >
                          {badge.label}
                        </span>
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </div>

          {/* Top Active Links */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <h3 className="text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
                Top Active Links
              </h3>
              <span className="font-mono text-[11px] text-zinc-500">{topEdges.length}</span>
            </div>

            {topEdges.length === 0 ? (
              <div className="rounded-lg border border-dashed border-zinc-800 bg-zinc-950/40 px-3 py-4 text-center text-xs text-zinc-500">
                No active links in this time window.
              </div>
            ) : (
              <div className="space-y-1.5">
                {topEdges.map((edge) => {
                  const edgeKey = `${edge.src_ip}->${edge.dst_ip}`;
                  return (
                    <button
                      key={edgeKey}
                      type="button"
                      onClick={() => onSelectEdge(edgeKey)}
                      className="w-full rounded-lg border border-zinc-800/80 bg-zinc-950/70 px-2.5 py-2 text-left transition hover:border-cyan-500/40 hover:bg-zinc-900"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate text-xs font-medium text-zinc-200">
                          {edge.src_alias || edge.src_ip} → {edge.dst_alias || edge.dst_ip}
                        </span>
                        <span className="shrink-0 font-mono text-[11px] font-semibold text-cyan-300">
                          {formatBytes(edge.total_bytes)}
                        </span>
                      </div>
                      <div className="mt-0.5 flex items-center justify-between font-mono text-[10px] text-zinc-500">
                        <span>
                          {edge.src_ip} → {edge.dst_ip}
                        </span>
                        <span>
                          {edge.flow_count} {edge.flow_count === 1 ? "flow" : "flows"}
                        </span>
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
