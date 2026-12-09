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
  Route,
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

interface TransitSummary {
  bytes: number;
  flows: number;
  edges: TopologyEdge[];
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

function nodeStatusBadge(node: TopologyNode): {
  classes: string;
  label: string;
} {
  if (node.role === "hub") {
    return {
      classes: "border-sky-500/25 bg-sky-500/10 text-sky-700 dark:text-sky-300",
      label: "Hub",
    };
  }
  if (node.role === "external" && node.is_broadcast) {
    return {
      classes: "border-subtle bg-surface-subtle text-secondary",
      label: "Broadcast",
    };
  }
  if (node.role === "external" && node.routed_via_ip) {
    return {
      classes: "border-teal-500/30 bg-teal-500/10 text-teal-700 dark:text-teal-300",
      label: "Routed LAN",
    };
  }
  if (node.role === "external") {
    return {
      classes: "border-indigo-500/25 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300",
      label: "External",
    };
  }
  if (!node.enabled) {
    return {
      classes: "border-amber-500/25 bg-amber-500/10 text-amber-700 dark:text-amber-300",
      label: "Disabled",
    };
  }
  if (node.online) {
    return {
      classes: "border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
      label: "Online",
    };
  }
  return {
    classes: "border-subtle bg-surface-subtle text-secondary",
    label: "Offline",
  };
}

function NodeRoleIcon({ node }: { node: TopologyNode }) {
  if (node.role === "hub") {
    return <Server className="h-4 w-4 text-sky-600 dark:text-sky-400" />;
  }
  if (node.role === "peer") {
    return (
      <Radio
        className={`h-4 w-4 ${
          !node.enabled
            ? "text-amber-600 dark:text-amber-400"
            : node.online
              ? "text-emerald-600 dark:text-emerald-400"
              : "text-muted"
        }`}
      />
    );
  }
  if (node.role === "external" && node.is_broadcast) {
    return <Radio className="h-4 w-4 text-muted" />;
  }
  if (node.role === "external" && node.routed_via_ip) {
    return <Route className="h-4 w-4 text-teal-600 dark:text-teal-400" />;
  }
  return <Globe className="h-4 w-4 text-indigo-600 dark:text-indigo-400" />;
}

export function TopologyPage({ onViewFlowsForNode, onViewFlowsForEdge }: TopologyPageProps) {
  const [range, setRange] = useState<FlowRange>("24h");
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [showBroadcast, setShowBroadcast] = useState(false);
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

  const allNodes = topology?.nodes ?? [];
  const broadcastCount = useMemo(
    () => allNodes.filter((n) => n.role === "external" && n.is_broadcast).length,
    [allNodes],
  );

  const visibleTopology = useMemo<FlowTopologyResponse | null>(() => {
    if (!topology) return null;
    if (showBroadcast || broadcastCount === 0) return topology;
    const hiddenIps = new Set(
      topology.nodes.filter((n) => n.role === "external" && n.is_broadcast).map((n) => n.ip),
    );
    return {
      range: topology.range,
      nodes: topology.nodes.filter((n) => !hiddenIps.has(n.ip)),
      edges: topology.edges.filter((e) => !hiddenIps.has(e.src_ip) && !hiddenIps.has(e.dst_ip)),
    };
  }, [broadcastCount, showBroadcast, topology]);

  const nodes = visibleTopology?.nodes ?? [];
  const edges = visibleTopology?.edges ?? [];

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

  const transitByIp = useMemo(() => {
    const map = new Map<string, TransitSummary>();
    const addTransit = (targetIp: string | null | undefined, edge: TopologyEdge) => {
      if (!targetIp || targetIp === edge.src_ip || targetIp === edge.dst_ip) return;
      const entry = map.get(targetIp) ?? { bytes: 0, flows: 0, edges: [] };
      entry.bytes += edge.total_bytes;
      entry.flows += edge.flow_count;
      entry.edges.push(edge);
      map.set(targetIp, entry);
    };
    const hubNode = nodes.find((n) => n.role === "hub");
    for (const e of edges) {
      const srcVia = nodeMap.get(e.src_ip)?.routed_via_ip ?? null;
      const dstVia = nodeMap.get(e.dst_ip)?.routed_via_ip ?? null;
      addTransit(srcVia, e);
      if (dstVia !== srcVia) {
        addTransit(dstVia, e);
      }
      if (hubNode && e.src_ip !== hubNode.ip && e.dst_ip !== hubNode.ip) {
        if (!(srcVia && srcVia === dstVia)) {
          addTransit(hubNode.ip, e);
        }
      }
    }
    for (const entry of map.values()) {
      entry.edges.sort((a, b) => b.total_bytes - a.total_bytes);
    }
    return map;
  }, [edges, nodeMap, nodes]);

  const sortedNodes = useMemo(() => {
    const rank = (role: TopologyNode["role"]) => (role === "hub" ? 0 : role === "peer" ? 1 : 2);
    return [...nodes].sort((a, b) => {
      const roleDiff = rank(a.role) - rank(b.role);
      if (roleDiff !== 0) return roleDiff;
      const aTotal = a.total_bytes + (transitByIp.get(a.ip)?.bytes ?? 0);
      const bTotal = b.total_bytes + (transitByIp.get(b.ip)?.bytes ?? 0);
      return bTotal - aTotal;
    });
  }, [nodes, transitByIp]);

  const topEdges = useMemo(
    () => [...edges].sort((a, b) => b.total_bytes - a.total_bytes).slice(0, 5),
    [edges],
  );

  const selectedNode = selectedIp ? (nodeMap.get(selectedIp) ?? null) : null;
  const selectedEdge = selectedEdgeKey
    ? (edges.find((e) => `${e.src_ip}->${e.dst_ip}` === selectedEdgeKey) ?? null)
    : null;
  const reverseEdge = selectedEdge
    ? (edges.find((e) => e.src_ip === selectedEdge.dst_ip && e.dst_ip === selectedEdge.src_ip) ??
      null)
    : null;

  const connectedEdges = useMemo(() => {
    if (!selectedNode) return [];
    return edges
      .filter((e) => e.src_ip === selectedNode.ip || e.dst_ip === selectedNode.ip)
      .sort((a, b) => b.total_bytes - a.total_bytes);
  }, [edges, selectedNode]);

  const modeStyle = status ? modeBadgeStyle(status.mode) : null;

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-primary">Topology</h1>
          <p className="mt-0.5 text-[13px] text-secondary">
            Interactive WireGuard hub-and-spoke traffic map with node &amp; link inspection.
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

          {/* Broadcast Filter Toggle */}
          {broadcastCount > 0 && (
            <button
              type="button"
              role="switch"
              aria-checked={showBroadcast}
              onClick={() => setShowBroadcast((v) => !v)}
              title="Toggle visibility of broadcast and multicast traffic"
              className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                showBroadcast
                  ? "border-indigo-500/30 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300"
                  : "border-subtle bg-surface text-secondary hover:text-primary"
              }`}
            >
              <Radio className="h-3.5 w-3.5" />
              Broadcast ({broadcastCount})
            </button>
          )}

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
        </div>
      </div>

      {/* Collector Metadata Strip (inline, no heavy card frame) */}
      {status && modeStyle && (
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2.5 px-1 py-0.5">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-medium ${modeStyle.classes}`}
              >
                <span className={`h-1.5 w-1.5 rounded-full ${modeStyle.dot}`} />
                collector:{modeStyle.label}
              </span>

              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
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

              <span className="inline-flex items-center gap-1.5 rounded-full border border-subtle bg-surface-subtle px-2.5 py-0.5 font-mono text-[11px] text-secondary">
                <Layers className="h-3 w-3 text-muted" />
                {status.active_map_entries} active map{" "}
                {status.active_map_entries === 1 ? "entry" : "entries"}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2.5 font-mono text-[11px] text-muted">
              <span className="inline-flex items-center gap-1">
                <Clock className="h-3 w-3" />
                {status.retention_days}d retention
              </span>
              <span>·</span>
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

      {/* Summary KPI Row */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-subtle bg-surface p-3.5 shadow-xs dark:shadow-none">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-secondary">Total Nodes</span>
            <Network className="h-4 w-4 text-muted" />
          </div>
          <div className="mt-1.5 font-mono text-xl font-semibold text-primary">{nodes.length}</div>
          <div className="mt-0.5 font-mono text-[11px] text-muted">
            {summary.hubCount} hub · {summary.peerCount} peers · {summary.externalCount} external
          </div>
        </div>

        <div className="rounded-xl border border-subtle bg-surface p-3.5 shadow-xs dark:shadow-none">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-secondary">Online Peers</span>
            <Users className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
          </div>
          <div className="mt-1.5 font-mono text-xl font-semibold text-emerald-600 dark:text-emerald-400">
            {summary.onlinePeers}
            <span className="text-sm font-normal text-muted"> / {summary.peerCount}</span>
          </div>
          <div className="mt-0.5 text-[11px] text-muted">Active WireGuard peers</div>
        </div>

        <div className="rounded-xl border border-subtle bg-surface p-3.5 shadow-xs dark:shadow-none">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-secondary">Active Links</span>
            <Share2 className="h-4 w-4 text-muted" />
          </div>
          <div className="mt-1.5 font-mono text-xl font-semibold text-primary">{edges.length}</div>
          <div className="mt-0.5 font-mono text-[11px] text-muted">
            {summary.totalFlows.toLocaleString()} {summary.totalFlows === 1 ? "flow" : "flows"} in{" "}
            {range}
          </div>
        </div>

        <div className="rounded-xl border border-subtle bg-surface p-3.5 shadow-xs dark:shadow-none">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-secondary">Observed Traffic</span>
            <ArrowDownUp className="h-4 w-4 text-muted" />
          </div>
          <div className="mt-1.5 font-mono text-xl font-semibold text-primary">
            {formatBytes(summary.observedBytes)}
          </div>
          <div className="mt-0.5 font-mono text-[11px] text-secondary">
            <span className="text-sky-600 dark:text-sky-400">↑</span>{" "}
            {formatBytes(summary.observedSent)} /{" "}
            <span className="text-emerald-600 dark:text-emerald-400">↓</span>{" "}
            {formatBytes(summary.observedRecv)}
          </div>
        </div>
      </div>

      {/* Main Workspace: Full-Width Canvas by default; Non-Overlapping Docked Inspector on select */}
      <div
        className={
          selectedNode || selectedEdge
            ? "grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_340px]"
            : ""
        }
      >
        <div className="min-w-0">
          <TopologyGraph
            topology={visibleTopology}
            range={range}
            loading={loading}
            selectedIp={selectedIp}
            selectedEdgeKey={selectedEdgeKey}
            onSelectIp={setSelectedIp}
            onSelectEdge={setSelectedEdgeKey}
          />
        </div>

        {(selectedNode || selectedEdge) && (
          <aside className="flex flex-col rounded-xl border border-subtle bg-surface p-5 shadow-xs dark:shadow-none">
            {selectedNode ? (
              <NodeInspector
                node={selectedNode}
                connectedEdges={connectedEdges}
                transitInfo={transitByIp.get(selectedNode.ip) ?? null}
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
                reverseEdge={reverseEdge}
                srcNode={nodeMap.get(selectedEdge.src_ip) ?? null}
                dstNode={nodeMap.get(selectedEdge.dst_ip) ?? null}
                onClear={() => setSelectedEdgeKey(null)}
                onSelectNode={(ip) => {
                  setSelectedEdgeKey(null);
                  setSelectedIp(ip);
                }}
                onInspectFlows={() => onViewFlowsForEdge(selectedEdge)}
              />
            ) : null}
          </aside>
        )}
      </div>

      {/* Bottom Nodes & Top Active Links Directory */}
      <TopologyDirectory
        nodes={sortedNodes}
        topEdges={topEdges}
        transitByIp={transitByIp}
        loading={loading}
        selectedIp={selectedIp}
        selectedEdgeKey={selectedEdgeKey}
        onSelectNode={(ip) => {
          setSelectedEdgeKey(null);
          setSelectedIp(ip);
        }}
        onSelectEdge={(edgeKey) => {
          setSelectedIp(null);
          setSelectedEdgeKey(edgeKey);
        }}
      />
    </div>
  );
}

function NodeInspector({
  node,
  connectedEdges,
  transitInfo,
  onClear,
  onSelectEdge,
  onSelectNode,
  onInspectFlows,
}: {
  node: TopologyNode;
  connectedEdges: TopologyEdge[];
  transitInfo: TransitSummary | null;
  onClear: () => void;
  onSelectEdge: (edgeKey: string) => void;
  onSelectNode: (ip: string) => void;
  onInspectFlows: () => void;
}) {
  const badge = nodeStatusBadge(node);

  return (
    <div className="flex h-full flex-col gap-4">
      <div className="flex items-start justify-between gap-2 border-b border-subtle pb-3">
        <div className="flex min-w-0 items-start gap-2.5">
          <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-subtle bg-surface-subtle">
            <NodeRoleIcon node={node} />
          </div>
          <div className="min-w-0">
            <div className="truncate text-sm font-semibold text-primary">
              {node.alias || node.ip}
            </div>
            <div className="mt-1 flex flex-wrap items-center gap-1.5">
              <span className="rounded border border-subtle bg-surface-subtle px-1.5 py-0.5 font-mono text-[11px] text-primary">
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
          className="rounded-lg border border-subtle bg-surface p-1.5 text-muted transition hover:bg-surface-hover hover:text-primary"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      </div>

      {/* Metrics Grid */}
      <div className="grid grid-cols-2 gap-2.5">
        <div className="rounded-lg border border-subtle bg-surface-subtle/60 p-2.5">
          <div className="text-[10px] uppercase tracking-wider text-muted">Sent</div>
          <div className="mt-0.5 font-mono text-sm font-semibold text-primary">
            <span className="mr-1 text-sky-600 dark:text-sky-400">↑</span>
            {formatBytes(node.bytes_sent)}
          </div>
        </div>
        <div className="rounded-lg border border-subtle bg-surface-subtle/60 p-2.5">
          <div className="text-[10px] uppercase tracking-wider text-muted">Recv</div>
          <div className="mt-0.5 font-mono text-sm font-semibold text-primary">
            <span className="mr-1 text-emerald-600 dark:text-emerald-400">↓</span>
            {formatBytes(node.bytes_recv)}
          </div>
        </div>
        <div className="rounded-lg border border-subtle bg-surface-subtle/60 p-2.5">
          <div className="text-[10px] uppercase tracking-wider text-muted">Total</div>
          <div className="mt-0.5 font-mono text-sm font-semibold text-primary">
            {formatBytes(node.total_bytes)}
          </div>
        </div>
        <div className="rounded-lg border border-subtle bg-surface-subtle/60 p-2.5">
          <div className="text-[10px] uppercase tracking-wider text-muted">Flows</div>
          <div className="mt-0.5 font-mono text-sm font-semibold text-primary">
            {node.flow_count.toLocaleString()}
          </div>
        </div>
      </div>

      {node.routed_subnets.length > 0 && (
        <div className="rounded-lg border border-subtle bg-surface-subtle/60 p-3">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-muted">
            Advertised Subnets
          </div>
          <div className="mt-1.5 flex flex-wrap gap-1.5">
            {node.routed_subnets.map((cidr) => (
              <span
                key={cidr}
                className="inline-flex items-center gap-1 rounded border border-teal-500/30 bg-teal-500/10 px-2 py-0.5 font-mono text-[11px] font-medium text-teal-700 dark:text-teal-300"
              >
                <Route className="h-3 w-3" />
                {cidr}
              </span>
            ))}
          </div>
        </div>
      )}

      {node.routed_via_ip && (
        <button
          type="button"
          onClick={() => onSelectNode(node.routed_via_ip!)}
          className="rounded-lg border border-teal-500/30 bg-teal-500/10 p-3 text-left transition hover:border-teal-500/50"
        >
          <div className="text-[10px] font-semibold uppercase tracking-wider text-teal-700 dark:text-teal-300">
            Routed Via Subnet Router
          </div>
          <div className="mt-1 flex items-center justify-between gap-2 text-xs font-medium text-primary">
            <span>
              {node.routed_via_alias || node.routed_via_ip} ({node.routed_via_ip})
            </span>
            {node.routed_via_subnet && (
              <span className="font-mono text-[11px] text-teal-700 dark:text-teal-300">
                {node.routed_via_subnet}
              </span>
            )}
          </div>
        </button>
      )}

      {transitInfo && transitInfo.bytes > 0 && (
        <div className="rounded-lg border border-sky-500/25 bg-sky-500/10 p-3">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-sky-700 dark:text-sky-300">
            Forwarded Transit
          </div>
          <div className="mt-1 flex items-baseline justify-between gap-2">
            <span className="font-mono text-sm font-semibold text-primary">
              {formatBytes(transitInfo.bytes)}
            </span>
            <span className="font-mono text-[11px] text-secondary">
              {transitInfo.flows.toLocaleString()} {transitInfo.flows === 1 ? "flow" : "flows"}
            </span>
          </div>
        </div>
      )}

      {/* Connected Links */}
      <div className="min-h-0 flex-1 space-y-2">
        <div className="flex items-center justify-between">
          <h3 className="text-[11px] font-semibold uppercase tracking-wider text-secondary">
            Connected Links
          </h3>
          <span className="font-mono text-[11px] text-muted">{connectedEdges.length}</span>
        </div>

        {connectedEdges.length === 0 ? (
          <div className="rounded-lg border border-dashed border-subtle bg-surface-subtle/40 px-3 py-5 text-center text-xs text-muted">
            No active direct traffic links in this time window.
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
                  className="rounded-lg border border-subtle bg-surface-subtle/60 p-2.5 transition hover:border-strong"
                >
                  <div className="flex items-center justify-between gap-2">
                    <button
                      type="button"
                      onClick={() => onSelectEdge(edgeKey)}
                      className="min-w-0 text-left text-xs font-medium text-primary hover:text-emerald-600 dark:hover:text-emerald-400"
                    >
                      <span className="mr-1.5 font-mono text-[11px] text-muted">
                        {isOutbound ? "→" : "←"}
                      </span>
                      <span className="truncate">{counterpartAlias || counterpartIp}</span>
                    </button>
                    <span className="shrink-0 font-mono text-[11px] font-semibold text-primary">
                      {formatBytes(edge.total_bytes)}
                    </span>
                  </div>
                  <div className="mt-1 flex items-center justify-between gap-2 text-[10px]">
                    <button
                      type="button"
                      onClick={() => onSelectNode(counterpartIp)}
                      className="font-mono text-muted hover:text-primary"
                    >
                      {counterpartIp}
                    </button>
                    <span className="font-mono text-muted">
                      {edge.flow_count} {edge.flow_count === 1 ? "flow" : "flows"}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {transitInfo && transitInfo.edges.length > 0 && (
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <h3 className="text-[11px] font-semibold uppercase tracking-wider text-secondary">
              Forwarded / Transit Links
            </h3>
            <span className="font-mono text-[11px] text-muted">{transitInfo.edges.length}</span>
          </div>
          <div className="max-h-44 space-y-1.5 overflow-y-auto pr-0.5">
            {transitInfo.edges.map((edge) => {
              const edgeKey = `${edge.src_ip}->${edge.dst_ip}`;
              return (
                <button
                  key={edgeKey}
                  type="button"
                  onClick={() => onSelectEdge(edgeKey)}
                  className="w-full rounded-lg border border-subtle bg-surface-subtle/60 p-2 text-left transition hover:border-strong hover:bg-surface-hover"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-xs font-medium text-primary">
                      {edge.src_alias || edge.src_ip} → {edge.dst_alias || edge.dst_ip}
                    </span>
                    <span className="shrink-0 font-mono text-[11px] font-semibold text-primary">
                      {formatBytes(edge.total_bytes)}
                    </span>
                  </div>
                  <div className="mt-0.5 flex items-center justify-between font-mono text-[10px] text-muted">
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
        </div>
      )}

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
  reverseEdge,
  srcNode,
  dstNode,
  onClear,
  onSelectNode,
  onInspectFlows,
}: {
  edge: TopologyEdge;
  reverseEdge: TopologyEdge | null;
  srcNode: TopologyNode | null;
  dstNode: TopologyNode | null;
  onClear: () => void;
  onSelectNode: (ip: string) => void;
  onInspectFlows: () => void;
}) {
  const combinedTotal = edge.total_bytes + (reverseEdge?.total_bytes ?? 0);
  const combinedFlows = edge.flow_count + (reverseEdge?.flow_count ?? 0);
  const mergedProtocols = Array.from(
    new Set([...edge.protocols, ...(reverseEdge?.protocols ?? [])]),
  );

  return (
    <div className="flex h-full flex-col gap-4">
      <div className="flex items-start justify-between gap-2 border-b border-subtle pb-3">
        <div className="min-w-0">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-emerald-600 dark:text-emerald-400">
            {reverseEdge ? "Bidirectional Traffic Link" : "Active Traffic Link"}
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-1.5 text-sm font-semibold text-primary">
            <span className="truncate">{edge.src_alias || edge.src_ip}</span>
            {reverseEdge ? (
              <ArrowDownUp className="h-3.5 w-3.5 shrink-0 text-muted" />
            ) : (
              <ArrowRight className="h-3.5 w-3.5 shrink-0 text-muted" />
            )}
            <span className="truncate">{edge.dst_alias || edge.dst_ip}</span>
          </div>
          <div className="mt-1 font-mono text-[11px] text-secondary">
            {edge.src_ip} {reverseEdge ? "↔" : "→"} {edge.dst_ip}
          </div>
        </div>

        <button
          type="button"
          onClick={onClear}
          aria-label="Clear link selection"
          className="rounded-lg border border-subtle bg-surface p-1.5 text-muted transition hover:bg-surface-hover hover:text-primary"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      </div>

      {/* Metrics */}
      <div className="grid grid-cols-2 gap-2.5">
        <div className="rounded-lg border border-subtle bg-surface-subtle/60 p-2.5">
          <div className="text-[10px] uppercase tracking-wider text-muted">Sent</div>
          <div className="mt-0.5 font-mono text-sm font-semibold text-primary">
            <span className="mr-1 text-sky-600 dark:text-sky-400">↑</span>
            {formatBytes(edge.bytes_sent)}
          </div>
        </div>
        <div className="rounded-lg border border-subtle bg-surface-subtle/60 p-2.5">
          <div className="text-[10px] uppercase tracking-wider text-muted">Recv</div>
          <div className="mt-0.5 font-mono text-sm font-semibold text-primary">
            <span className="mr-1 text-emerald-600 dark:text-emerald-400">↓</span>
            {formatBytes(edge.bytes_recv)}
          </div>
        </div>
        <div className="rounded-lg border border-subtle bg-surface-subtle/60 p-2.5">
          <div className="text-[10px] uppercase tracking-wider text-muted">Total</div>
          <div className="mt-0.5 font-mono text-sm font-semibold text-primary">
            {formatBytes(combinedTotal)}
          </div>
        </div>
        <div className="rounded-lg border border-subtle bg-surface-subtle/60 p-2.5">
          <div className="text-[10px] uppercase tracking-wider text-muted">Flows</div>
          <div className="mt-0.5 font-mono text-sm font-semibold text-primary">
            {combinedFlows.toLocaleString()}
          </div>
        </div>
      </div>

      {reverseEdge && (
        <div className="space-y-1.5 rounded-lg border border-subtle bg-surface-subtle/60 p-2.5">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-muted">
            Direction Breakdown
          </div>
          <div className="flex items-center justify-between font-mono text-[11px]">
            <span className="truncate text-secondary">
              {edge.src_alias || edge.src_ip} → {edge.dst_alias || edge.dst_ip}
            </span>
            <span className="shrink-0 font-semibold text-primary">
              {formatBytes(edge.total_bytes)}
            </span>
          </div>
          <div className="flex items-center justify-between font-mono text-[11px]">
            <span className="truncate text-secondary">
              {reverseEdge.src_alias || reverseEdge.src_ip} →{" "}
              {reverseEdge.dst_alias || reverseEdge.dst_ip}
            </span>
            <span className="shrink-0 font-semibold text-primary">
              {formatBytes(reverseEdge.total_bytes)}
            </span>
          </div>
        </div>
      )}

      {/* Protocols */}
      <div className="space-y-2">
        <div className="text-[11px] font-semibold uppercase tracking-wider text-secondary">
          Protocols Observed
        </div>
        {mergedProtocols.length === 0 ? (
          <div className="text-xs text-muted">No protocol tags recorded.</div>
        ) : (
          <div className="flex flex-wrap gap-1.5">
            {mergedProtocols.map((proto) => (
              <span
                key={proto}
                className="rounded border border-subtle bg-surface-subtle px-2 py-0.5 font-mono text-[11px] text-secondary"
              >
                {proto}
              </span>
            ))}
          </div>
        )}
      </div>

      {/* Quick Endpoint Jump */}
      <div className="space-y-2">
        <div className="text-[11px] font-semibold uppercase tracking-wider text-secondary">
          Endpoints
        </div>
        <div className="grid grid-cols-2 gap-2">
          <button
            type="button"
            disabled={!srcNode}
            onClick={() => onSelectNode(edge.src_ip)}
            className="rounded-lg border border-subtle bg-surface-subtle/60 px-2.5 py-2 text-left transition hover:border-strong hover:bg-surface-hover disabled:opacity-50"
          >
            <div className="text-[10px] uppercase text-muted">Source</div>
            <div className="truncate text-xs font-medium text-primary">
              {edge.src_alias || edge.src_ip}
            </div>
            <div className="truncate font-mono text-[10px] text-secondary">{edge.src_ip}</div>
          </button>

          <button
            type="button"
            disabled={!dstNode}
            onClick={() => onSelectNode(edge.dst_ip)}
            className="rounded-lg border border-subtle bg-surface-subtle/60 px-2.5 py-2 text-left transition hover:border-strong hover:bg-surface-hover disabled:opacity-50"
          >
            <div className="text-[10px] uppercase text-muted">Destination</div>
            <div className="truncate text-xs font-medium text-primary">
              {edge.dst_alias || edge.dst_ip}
            </div>
            <div className="truncate font-mono text-[10px] text-secondary">{edge.dst_ip}</div>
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

function TopologyDirectory({
  nodes,
  topEdges,
  transitByIp,
  loading,
  selectedIp,
  selectedEdgeKey,
  onSelectNode,
  onSelectEdge,
}: {
  nodes: TopologyNode[];
  topEdges: TopologyEdge[];
  transitByIp: Map<string, TransitSummary>;
  loading: boolean;
  selectedIp: string | null;
  selectedEdgeKey: string | null;
  onSelectNode: (ip: string) => void;
  onSelectEdge: (edgeKey: string) => void;
}) {
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      {/* Clickable Nodes List */}
      <div className="rounded-xl border border-subtle bg-surface p-4 shadow-xs dark:shadow-none">
        <div className="mb-3 flex items-center justify-between border-b border-subtle pb-2.5">
          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-secondary">Nodes</h3>
            <p className="text-[11px] text-muted">Click a node to open details in the inspector</p>
          </div>
          <span className="font-mono text-xs text-muted">{nodes.length}</span>
        </div>

        {loading && nodes.length === 0 ? (
          <div className="py-6 text-center text-xs text-muted">Loading topology index...</div>
        ) : nodes.length === 0 ? (
          <div className="rounded-lg border border-dashed border-subtle bg-surface-subtle/40 px-3 py-4 text-center text-xs text-muted">
            No nodes recorded yet.
          </div>
        ) : (
          <div className="grid max-h-60 gap-1.5 overflow-y-auto pr-0.5 sm:grid-cols-2">
            {nodes.map((node) => {
              const badge = nodeStatusBadge(node);
              const isSelected = selectedIp === node.ip;
              const transitBytes = transitByIp.get(node.ip)?.bytes ?? 0;
              const displayBytes = node.total_bytes + transitBytes;
              return (
                <button
                  key={node.ip}
                  type="button"
                  onClick={() => onSelectNode(node.ip)}
                  className={`flex w-full items-center justify-between gap-2 rounded-lg border px-2.5 py-2 text-left transition ${
                    isSelected
                      ? "border-emerald-500/50 bg-emerald-500/10"
                      : "border-subtle bg-surface-subtle/60 hover:border-strong hover:bg-surface-hover"
                  }`}
                >
                  <div className="flex min-w-0 items-center gap-2">
                    <NodeRoleIcon node={node} />
                    <div className="min-w-0">
                      <div className="truncate text-xs font-medium text-primary">
                        {node.alias || node.ip}
                      </div>
                      <div className="truncate font-mono text-[10px] text-muted">
                        {node.ip}
                        {node.routed_subnets.length > 0 && (
                          <span className="ml-1.5 text-teal-600 dark:text-teal-400">
                            · +{node.routed_subnets.length}{" "}
                            {node.routed_subnets.length === 1 ? "subnet" : "subnets"}
                          </span>
                        )}
                        {node.routed_via_alias && (
                          <span className="ml-1.5 text-teal-600 dark:text-teal-400">
                            · via {node.routed_via_alias}
                          </span>
                        )}
                      </div>
                    </div>
                  </div>
                  <div className="shrink-0 text-right">
                    <div className="font-mono text-[11px] font-semibold text-primary">
                      {formatBytes(displayBytes)}
                      {transitBytes > 0 && node.total_bytes === 0 && (
                        <span className="ml-1 text-[9px] font-normal text-sky-600 dark:text-sky-400">
                          transit
                        </span>
                      )}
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
      <div className="rounded-xl border border-subtle bg-surface p-4 shadow-xs dark:shadow-none">
        <div className="mb-3 flex items-center justify-between border-b border-subtle pb-2.5">
          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-secondary">
              Top Active Links
            </h3>
            <p className="text-[11px] text-muted">
              Click a link to inspect traffic &amp; protocols
            </p>
          </div>
          <span className="font-mono text-xs text-muted">{topEdges.length}</span>
        </div>

        {loading && topEdges.length === 0 ? (
          <div className="py-6 text-center text-xs text-muted">Loading active links...</div>
        ) : topEdges.length === 0 ? (
          <div className="rounded-lg border border-dashed border-subtle bg-surface-subtle/40 px-3 py-4 text-center text-xs text-muted">
            No active links in this time window.
          </div>
        ) : (
          <div className="max-h-60 space-y-1.5 overflow-y-auto pr-0.5">
            {topEdges.map((edge) => {
              const edgeKey = `${edge.src_ip}->${edge.dst_ip}`;
              const isSelected = selectedEdgeKey === edgeKey;
              return (
                <button
                  key={edgeKey}
                  type="button"
                  onClick={() => onSelectEdge(edgeKey)}
                  className={`w-full rounded-lg border px-3 py-2 text-left transition ${
                    isSelected
                      ? "border-emerald-500/50 bg-emerald-500/10"
                      : "border-subtle bg-surface-subtle/60 hover:border-strong hover:bg-surface-hover"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-xs font-medium text-primary">
                      {edge.src_alias || edge.src_ip} → {edge.dst_alias || edge.dst_ip}
                    </span>
                    <span className="shrink-0 font-mono text-[11px] font-semibold text-primary">
                      {formatBytes(edge.total_bytes)}
                    </span>
                  </div>
                  <div className="mt-0.5 flex items-center justify-between font-mono text-[10px] text-muted">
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
    </div>
  );
}
