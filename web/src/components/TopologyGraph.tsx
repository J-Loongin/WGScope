import { Filter, Globe, Network, Radio, Server, X } from "lucide-react";
import { useMemo, useState } from "react";
import type { FlowRange, FlowTopologyResponse, TopologyEdge, TopologyNode } from "../api/types.ts";
import { formatBytes } from "../utils/format.ts";

interface TopologyGraphProps {
  topology: FlowTopologyResponse | null;
  range: FlowRange;
  loading: boolean;
  selectedIp: string | null;
  onSelectIp: (ip: string | null) => void;
  onFilterFlowsByNode: (node: TopologyNode) => void;
}

interface PositionedNode {
  node: TopologyNode;
  x: number;
  y: number;
  radius: number;
}

interface PositionedEdge {
  edge: TopologyEdge;
  key: string;
  d: string;
  midX: number;
  midY: number;
  strokeWidth: number;
  hasReverse: boolean;
}

const SVG_WIDTH = 920;
const SVG_HEIGHT = 500;
const CENTER_X = 460;
const CENTER_Y = 250;
const PEER_RADIUS = 142;
const EXTERNAL_RX = 338;
const EXTERNAL_RY = 198;

function truncateLabel(text: string, maxLen = 16): string {
  if (text.length <= maxLen) return text;
  return `${text.slice(0, maxLen - 1)}…`;
}

function getNodeRadius(role: TopologyNode["role"]): number {
  if (role === "hub") return 24;
  if (role === "peer") return 16;
  return 14;
}

function getPeerColors(node: TopologyNode): {
  fill: string;
  stroke: string;
  ring: string;
  textClass: string;
  statusLabel: string;
} {
  if (!node.enabled) {
    return {
      fill: "#272013",
      stroke: "#f59e0b",
      ring: "rgba(245, 158, 11, 0.28)",
      textClass: "border-amber-500/30 bg-amber-500/10 text-amber-300",
      statusLabel: "Disabled",
    };
  }
  if (node.online) {
    return {
      fill: "#062c22",
      stroke: "#10b981",
      ring: "rgba(16, 185, 129, 0.35)",
      textClass: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
      statusLabel: "Online",
    };
  }
  return {
    fill: "#18181b",
    stroke: "#71717a",
    ring: "rgba(113, 113, 122, 0.2)",
    textClass: "border-zinc-700 bg-zinc-800/80 text-zinc-300",
    statusLabel: "Offline",
  };
}

function layoutNodes(nodes: TopologyNode[]): Map<string, PositionedNode> {
  const map = new Map<string, PositionedNode>();
  const hubs = nodes.filter((n) => n.role === "hub");
  const peers = nodes.filter((n) => n.role === "peer");
  const externals = nodes.filter((n) => n.role === "external");

  hubs.forEach((node, idx) => {
    const offsetX = hubs.length === 1 ? 0 : (idx - (hubs.length - 1) / 2) * 70;
    map.set(node.ip, {
      node,
      x: CENTER_X + offsetX,
      y: CENTER_Y,
      radius: getNodeRadius("hub"),
    });
  });

  const peerStep = peers.length > 0 ? (Math.PI * 2) / peers.length : 0;
  peers.forEach((node, idx) => {
    const angle = -Math.PI / 2 + idx * peerStep;
    const ringFactor = peers.length > 10 && idx % 2 === 1 ? 1.18 : 1;
    map.set(node.ip, {
      node,
      x: CENTER_X + Math.cos(angle) * PEER_RADIUS * ringFactor,
      y: CENTER_Y + Math.sin(angle) * PEER_RADIUS * ringFactor,
      radius: getNodeRadius("peer"),
    });
  });

  const extStep = externals.length > 0 ? (Math.PI * 2) / externals.length : 0;
  const extPhase = -Math.PI / 4;
  externals.forEach((node, idx) => {
    const angle = extPhase + idx * extStep;
    map.set(node.ip, {
      node,
      x: CENTER_X + Math.cos(angle) * EXTERNAL_RX,
      y: CENTER_Y + Math.sin(angle) * EXTERNAL_RY,
      radius: getNodeRadius("external"),
    });
  });

  return map;
}

function buildEdgePath(
  src: PositionedNode,
  dst: PositionedNode,
  hasReverse: boolean,
): { d: string; midX: number; midY: number } {
  const dx = dst.x - src.x;
  const dy = dst.y - src.y;
  const dist = Math.hypot(dx, dy) || 1;
  const ux = dx / dist;
  const uy = dy / dist;

  // Normal vector for curve bowing when bidirectional or to give subtle arc
  const nx = -uy;
  const ny = ux;
  const curveOffset = hasReverse ? 24 : 10;

  const startX = src.x + ux * (src.radius + 3);
  const startY = src.y + uy * (src.radius + 3);
  const endX = dst.x - ux * (dst.radius + 7);
  const endY = dst.y - uy * (dst.radius + 7);

  const ctrlX = (startX + endX) / 2 + nx * curveOffset;
  const ctrlY = (startY + endY) / 2 + ny * curveOffset;

  // Quadratic midpoint at t = 0.5
  const midX = 0.25 * startX + 0.5 * ctrlX + 0.25 * endX;
  const midY = 0.25 * startY + 0.5 * ctrlY + 0.25 * endY;

  return {
    d: `M ${startX.toFixed(1)} ${startY.toFixed(1)} Q ${ctrlX.toFixed(1)} ${ctrlY.toFixed(1)} ${endX.toFixed(1)} ${endY.toFixed(1)}`,
    midX,
    midY,
  };
}

export function TopologyGraph({
  topology,
  range,
  loading,
  selectedIp,
  onSelectIp,
  onFilterFlowsByNode,
}: TopologyGraphProps) {
  const [hoveredEdgeKey, setHoveredEdgeKey] = useState<string | null>(null);
  const [hoveredNodeIp, setHoveredNodeIp] = useState<string | null>(null);

  const nodes = topology?.nodes ?? [];
  const edges = topology?.edges ?? [];

  const positionedMap = useMemo(() => layoutNodes(nodes), [nodes]);
  const positionedList = useMemo(() => Array.from(positionedMap.values()), [positionedMap]);

  const positionedEdges = useMemo<PositionedEdge[]>(() => {
    if (edges.length === 0) return [];
    const pairSet = new Set(edges.map((e) => `${e.src_ip}->${e.dst_ip}`));
    const maxLog = edges.reduce(
      (max, e) => Math.max(max, Math.log10(Math.max(1, e.total_bytes) + 1)),
      1,
    );

    const results: PositionedEdge[] = [];
    for (const edge of edges) {
      const src = positionedMap.get(edge.src_ip);
      const dst = positionedMap.get(edge.dst_ip);
      if (!src || !dst || src.node.ip === dst.node.ip) continue;

      const hasReverse = pairSet.has(`${edge.dst_ip}->${edge.src_ip}`);
      const { d, midX, midY } = buildEdgePath(src, dst, hasReverse);
      const edgeLog = Math.log10(Math.max(1, edge.total_bytes) + 1);
      const strokeWidth = 1.4 + (edgeLog / maxLog) * 4.4;

      results.push({
        edge,
        key: `${edge.src_ip}->${edge.dst_ip}`,
        d,
        midX,
        midY,
        strokeWidth,
        hasReverse,
      });
    }
    return results;
  }, [edges, positionedMap]);

  const activeFocusIp = hoveredNodeIp ?? selectedIp;
  const connectedIps = useMemo(() => {
    const set = new Set<string>();
    if (!activeFocusIp) return set;
    set.add(activeFocusIp);
    for (const e of edges) {
      if (e.src_ip === activeFocusIp) set.add(e.dst_ip);
      if (e.dst_ip === activeFocusIp) set.add(e.src_ip);
    }
    return set;
  }, [activeFocusIp, edges]);

  const selectedNode = selectedIp ? (positionedMap.get(selectedIp)?.node ?? null) : null;
  const hoveredEdgeObj = hoveredEdgeKey
    ? (positionedEdges.find((e) => e.key === hoveredEdgeKey) ?? null)
    : null;

  const hasHub = nodes.some((n) => n.role === "hub");
  const hasPeers = nodes.some((n) => n.role === "peer");
  const hasExternals = nodes.some((n) => n.role === "external");

  return (
    <div className="rounded-xl border border-zinc-800 bg-zinc-900/70 p-5">
      {/* Top Bar */}
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-zinc-100">Traffic Topology ({range})</h2>
          <p className="mt-0.5 text-[11px] text-zinc-400">
            Radial hub-and-spoke flow map. Hover edges for protocol details or click any node to
            inspect and filter.
          </p>
        </div>

        {/* Legend */}
        <div className="flex flex-wrap items-center gap-3 text-[11px] text-zinc-400">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full border border-cyan-400 bg-cyan-500/30" />
            wg0 Hub
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full border border-emerald-400 bg-emerald-500/30 shadow-[0_0_6px_rgba(16,185,129,0.7)]" />
            Online Peer
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full border border-zinc-500 bg-zinc-700" />
            Offline
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full border border-amber-400 bg-amber-500/25" />
            Disabled
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm border border-violet-400 bg-violet-500/25" />
            External / LAN
          </span>
        </div>
      </div>

      {loading && nodes.length === 0 ? (
        <div className="flex h-72 items-center justify-center text-xs text-zinc-500">
          Building traffic topology...
        </div>
      ) : nodes.length === 0 ? (
        <div className="flex h-72 items-center justify-center rounded-lg border border-dashed border-zinc-800 bg-zinc-950/50 text-xs text-zinc-500">
          No topology nodes or flow edges observed in this time window.
        </div>
      ) : (
        <div className="relative overflow-hidden rounded-xl border border-zinc-800/80 bg-zinc-950/80">
          <svg
            viewBox={`0 0 ${SVG_WIDTH} ${SVG_HEIGHT}`}
            className="h-auto max-h-[500px] w-full select-none"
            role="img"
            aria-label="WireGuard traffic topology radial graph"
            onClick={(e) => {
              if (e.target === e.currentTarget) {
                onSelectIp(null);
              }
            }}
          >
            <defs>
              <radialGradient id="wgscope-bg-glow" cx="50%" cy="50%" r="55%">
                <stop offset="0%" stopColor="rgba(16, 185, 129, 0.08)" />
                <stop offset="55%" stopColor="rgba(6, 182, 212, 0.03)" />
                <stop offset="100%" stopColor="rgba(9, 9, 11, 0)" />
              </radialGradient>

              <filter id="wgscope-emerald-glow" x="-40%" y="-40%" width="180%" height="180%">
                <feGaussianBlur stdDeviation="3.5" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>

              <marker
                id="arrow-default"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="5.5"
                markerHeight="5.5"
                orient="auto-start-reverse"
              >
                <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#38bdf8" opacity="0.85" />
              </marker>
              <marker
                id="arrow-active"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#34d399" />
              </marker>
              <marker
                id="arrow-dim"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="5"
                markerHeight="5"
                orient="auto-start-reverse"
              >
                <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#3f3f46" />
              </marker>
            </defs>

            {/* Subtle dark-tech background glow & guide rings */}
            <rect
              x={0}
              y={0}
              width={SVG_WIDTH}
              height={SVG_HEIGHT}
              fill="url(#wgscope-bg-glow)"
              onClick={() => onSelectIp(null)}
            />

            {hasPeers && (
              <circle
                cx={CENTER_X}
                cy={CENTER_Y}
                r={PEER_RADIUS}
                fill="none"
                stroke="#27272a"
                strokeWidth={1}
                strokeDasharray="4 6"
                pointerEvents="none"
              />
            )}

            {hasExternals && (
              <ellipse
                cx={CENTER_X}
                cy={CENTER_Y}
                rx={EXTERNAL_RX}
                ry={EXTERNAL_RY}
                fill="none"
                stroke="#1f2937"
                strokeWidth={1}
                strokeDasharray="3 7"
                pointerEvents="none"
              />
            )}

            {!hasHub && nodes.length > 0 && (
              <circle
                cx={CENTER_X}
                cy={CENTER_Y}
                r={6}
                fill="#18181b"
                stroke="#27272a"
                strokeWidth={1.5}
                pointerEvents="none"
              />
            )}

            {/* Edges */}
            {positionedEdges.map((item) => {
              const isEdgeHovered = hoveredEdgeKey === item.key;
              const isConnectedToFocus =
                activeFocusIp !== null &&
                (item.edge.src_ip === activeFocusIp || item.edge.dst_ip === activeFocusIp);
              const isDimmed =
                (activeFocusIp !== null && !isConnectedToFocus && !isEdgeHovered) ||
                (hoveredEdgeKey !== null && !isEdgeHovered);

              const highlighted = isEdgeHovered || isConnectedToFocus;
              const baseStroke = highlighted ? "#10b981" : isDimmed ? "#27272a" : "#0284c7";
              const markerId = highlighted
                ? "url(#arrow-active)"
                : isDimmed
                  ? "url(#arrow-dim)"
                  : "url(#arrow-default)";

              return (
                <g
                  key={item.key}
                  onMouseEnter={() => setHoveredEdgeKey(item.key)}
                  onMouseLeave={() => setHoveredEdgeKey(null)}
                >
                  {/* Base weighted edge */}
                  <path
                    d={item.d}
                    fill="none"
                    stroke={baseStroke}
                    strokeWidth={highlighted ? item.strokeWidth + 0.8 : item.strokeWidth}
                    strokeOpacity={isDimmed ? 0.3 : highlighted ? 0.92 : 0.55}
                    strokeLinecap="round"
                    markerEnd={markerId}
                  />

                  {/* Animated dashed pulse for active traffic */}
                  {item.edge.total_bytes > 0 && !isDimmed && (
                    <path
                      d={item.d}
                      fill="none"
                      stroke={highlighted ? "#6ee7b7" : "#38bdf8"}
                      strokeWidth={Math.max(1.2, Math.min(2.5, item.strokeWidth * 0.48))}
                      strokeDasharray="6 12"
                      strokeLinecap="round"
                      opacity={highlighted ? 0.95 : 0.65}
                      pointerEvents="none"
                    >
                      <animate
                        attributeName="stroke-dashoffset"
                        from="36"
                        to="0"
                        dur={highlighted ? "1.1s" : "1.8s"}
                        repeatCount="indefinite"
                      />
                    </path>
                  )}

                  {/* Wide invisible hit target for easy hover */}
                  <path
                    d={item.d}
                    fill="none"
                    stroke="transparent"
                    strokeWidth={16}
                    className="cursor-pointer"
                    onClick={() => onSelectIp(item.edge.src_ip)}
                  />
                </g>
              );
            })}

            {/* Nodes */}
            {positionedList.map(({ node, x, y, radius }) => {
              const isSelected = selectedIp === node.ip;
              const isHovered = hoveredNodeIp === node.ip;
              const isDimmed = activeFocusIp !== null && !connectedIps.has(node.ip) && !isHovered;

              const peerColors = getPeerColors(node);
              const labelY = y + radius + 14;
              const sublabelY = labelY + 12;

              return (
                <g
                  key={node.ip}
                  transform={`translate(${x.toFixed(1)}, ${y.toFixed(1)})`}
                  className="cursor-pointer"
                  opacity={isDimmed ? 0.32 : 1}
                  onMouseEnter={() => setHoveredNodeIp(node.ip)}
                  onMouseLeave={() => setHoveredNodeIp(null)}
                  onClick={(e) => {
                    e.stopPropagation();
                    onSelectIp(isSelected ? null : node.ip);
                  }}
                >
                  {/* Selection / Hover outer ring */}
                  {(isSelected || isHovered) && (
                    <circle
                      r={radius + 7}
                      fill="none"
                      stroke={isSelected ? "#34d399" : "#38bdf8"}
                      strokeWidth={1.5}
                      strokeDasharray={isSelected ? undefined : "3 3"}
                      opacity={0.9}
                    />
                  )}

                  {node.role === "hub" && (
                    <>
                      <circle
                        r={radius + 5}
                        fill="rgba(6, 182, 212, 0.12)"
                        stroke="rgba(34, 211, 238, 0.35)"
                        strokeWidth={1}
                      />
                      <circle
                        r={radius}
                        fill="#082f49"
                        stroke="#22d3ee"
                        strokeWidth={2.2}
                        filter="url(#wgscope-emerald-glow)"
                      />
                      <text
                        y={4}
                        textAnchor="middle"
                        className="fill-cyan-200 font-mono text-[11px] font-bold"
                      >
                        wg0
                      </text>
                    </>
                  )}

                  {node.role === "peer" && (
                    <>
                      {node.online && node.enabled && (
                        <circle
                          r={radius + 4}
                          fill={peerColors.ring}
                          filter="url(#wgscope-emerald-glow)"
                        />
                      )}
                      <circle
                        r={radius}
                        fill={peerColors.fill}
                        stroke={peerColors.stroke}
                        strokeWidth={2}
                      />
                      <circle
                        r={4}
                        fill={!node.enabled ? "#fbbf24" : node.online ? "#34d399" : "#71717a"}
                      />
                    </>
                  )}

                  {node.role === "external" && (
                    <>
                      <rect
                        x={-radius}
                        y={-radius}
                        width={radius * 2}
                        height={radius * 2}
                        rx={5}
                        fill="#1e1b4b"
                        stroke="#8b5cf6"
                        strokeWidth={1.8}
                      />
                      <circle r={3.5} fill="#a78bfa" />
                    </>
                  )}

                  {/* Alias & IP labels */}
                  <g transform={`translate(0, ${labelY - y})`}>
                    <rect
                      x={-60}
                      y={-10}
                      width={120}
                      height={26}
                      rx={4}
                      fill="rgba(9, 9, 11, 0.78)"
                    />
                    <text
                      y={1}
                      textAnchor="middle"
                      className="fill-zinc-100 text-[10.5px] font-semibold"
                    >
                      {truncateLabel(node.alias || node.ip, 18)}
                    </text>
                    <text
                      y={sublabelY - labelY}
                      textAnchor="middle"
                      className="fill-zinc-400 font-mono text-[9.5px]"
                    >
                      {node.ip}
                    </text>
                  </g>
                </g>
              );
            })}
          </svg>

          {/* Edge Hover Tooltip */}
          {hoveredEdgeObj && (
            <div
              className="pointer-events-none absolute z-20 w-64 rounded-lg border border-zinc-700 bg-zinc-950/95 p-3 text-[11px] shadow-2xl backdrop-blur"
              style={{
                left:
                  hoveredEdgeObj.midX > SVG_WIDTH * 0.62
                    ? undefined
                    : `${Math.max(2, (hoveredEdgeObj.midX / SVG_WIDTH) * 100)}%`,
                right:
                  hoveredEdgeObj.midX > SVG_WIDTH * 0.62
                    ? `${Math.max(2, ((SVG_WIDTH - hoveredEdgeObj.midX) / SVG_WIDTH) * 100)}%`
                    : undefined,
                top:
                  hoveredEdgeObj.midY > SVG_HEIGHT * 0.65
                    ? undefined
                    : `${Math.max(4, (hoveredEdgeObj.midY / SVG_HEIGHT) * 100)}%`,
                bottom:
                  hoveredEdgeObj.midY > SVG_HEIGHT * 0.65
                    ? `${Math.max(4, ((SVG_HEIGHT - hoveredEdgeObj.midY) / SVG_HEIGHT) * 100)}%`
                    : undefined,
              }}
            >
              <div className="mb-1.5 border-b border-zinc-800 pb-1.5">
                <div className="truncate font-semibold text-zinc-100">
                  {hoveredEdgeObj.edge.src_alias || hoveredEdgeObj.edge.src_ip} →{" "}
                  {hoveredEdgeObj.edge.dst_alias || hoveredEdgeObj.edge.dst_ip}
                </div>
                <div className="font-mono text-[10px] text-zinc-400">
                  {hoveredEdgeObj.edge.src_ip} → {hoveredEdgeObj.edge.dst_ip}
                </div>
              </div>

              <div className="space-y-1 font-mono">
                <div className="flex justify-between">
                  <span className="text-cyan-400">Sent</span>
                  <span className="text-zinc-100">
                    {formatBytes(hoveredEdgeObj.edge.bytes_sent)}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-emerald-400">Recv</span>
                  <span className="text-zinc-100">
                    {formatBytes(hoveredEdgeObj.edge.bytes_recv)}
                  </span>
                </div>
                <div className="flex justify-between border-t border-zinc-800/80 pt-1">
                  <span className="text-zinc-400">
                    Total ({hoveredEdgeObj.edge.flow_count} flows)
                  </span>
                  <span className="font-semibold text-zinc-100">
                    {formatBytes(hoveredEdgeObj.edge.total_bytes)}
                  </span>
                </div>
              </div>

              {hoveredEdgeObj.edge.protocols.length > 0 && (
                <div className="mt-2 flex flex-wrap gap-1 border-t border-zinc-800/80 pt-1.5">
                  {hoveredEdgeObj.edge.protocols.map((proto) => (
                    <span
                      key={proto}
                      className="rounded border border-zinc-700 bg-zinc-900 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300"
                    >
                      {proto}
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Selected Node Inspector Strip */}
      {selectedNode && (
        <div className="mt-4 flex flex-wrap items-center justify-between gap-4 rounded-xl border border-emerald-500/30 bg-zinc-950/90 px-4 py-3">
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-zinc-800 bg-zinc-900">
              {selectedNode.role === "hub" ? (
                <Server className="h-4 w-4 text-cyan-400" />
              ) : selectedNode.role === "peer" ? (
                <Radio
                  className={`h-4 w-4 ${
                    !selectedNode.enabled
                      ? "text-amber-400"
                      : selectedNode.online
                        ? "text-emerald-400"
                        : "text-zinc-400"
                  }`}
                />
              ) : (
                <Globe className="h-4 w-4 text-violet-400" />
              )}
            </div>

            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm font-semibold text-zinc-100">
                  {selectedNode.alias || selectedNode.ip}
                </span>
                <span className="rounded border border-zinc-700 bg-zinc-900 px-2 py-0.5 font-mono text-xs text-emerald-400">
                  {selectedNode.ip}
                </span>
                <span className="inline-flex items-center gap-1 rounded-full border border-zinc-700 bg-zinc-900 px-2 py-0.5 text-[10px] font-medium uppercase tracking-wider text-zinc-300">
                  <Network className="h-2.5 w-2.5" />
                  {selectedNode.role}
                </span>
                {selectedNode.role === "peer" && (
                  <span
                    className={`rounded-full border px-2 py-0.5 text-[10px] font-medium ${getPeerColors(selectedNode).textClass}`}
                  >
                    {getPeerColors(selectedNode).statusLabel}
                  </span>
                )}
              </div>
              <div className="mt-1 flex flex-wrap items-center gap-4 font-mono text-xs text-zinc-400">
                <span>
                  Sent:{" "}
                  <strong className="text-cyan-400">{formatBytes(selectedNode.bytes_sent)}</strong>
                </span>
                <span>
                  Recv:{" "}
                  <strong className="text-emerald-400">
                    {formatBytes(selectedNode.bytes_recv)}
                  </strong>
                </span>
                <span>
                  Total:{" "}
                  <strong className="text-zinc-100">{formatBytes(selectedNode.total_bytes)}</strong>
                </span>
                <span>
                  Flows: <strong className="text-zinc-200">{selectedNode.flow_count}</strong>
                </span>
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => onFilterFlowsByNode(selectedNode)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-emerald-500"
            >
              <Filter className="h-3.5 w-3.5" />
              Filter 5-Tuple Flows
            </button>
            <button
              type="button"
              onClick={() => onSelectIp(null)}
              aria-label="Clear node selection"
              className="rounded-lg border border-zinc-700 bg-zinc-800 p-1.5 text-zinc-300 hover:bg-zinc-700"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
