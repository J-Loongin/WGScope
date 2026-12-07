import { Maximize2, ZoomIn, ZoomOut } from "lucide-react";
import { useMemo, useRef, useState } from "react";
import type { FlowRange, FlowTopologyResponse, TopologyEdge, TopologyNode } from "../api/types.ts";
import { formatBytes } from "../utils/format.ts";

interface TopologyGraphProps {
  topology: FlowTopologyResponse | null;
  range: FlowRange;
  loading: boolean;
  selectedIp: string | null;
  selectedEdgeKey: string | null;
  onSelectIp: (ip: string | null) => void;
  onSelectEdge: (edgeKey: string | null) => void;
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
const PEER_RADIUS = 175;
const EXTERNAL_RX = 345;
const EXTERNAL_RY = 205;
const MIN_ZOOM = 0.6;
const MAX_ZOOM = 2.0;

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

function layoutNodes(nodes: TopologyNode[]): {
  map: Map<string, PositionedNode>;
  showPeerRing: boolean;
  showExternalRing: boolean;
} {
  const map = new Map<string, PositionedNode>();
  const hubs = nodes.filter((n) => n.role === "hub");
  const peers = nodes.filter((n) => n.role === "peer");
  const externals = nodes.filter((n) => n.role === "external");

  // Clean horizontal two-node layout: 1 hub + 1 peer + no externals
  if (hubs.length === 1 && peers.length === 1 && externals.length === 0) {
    const hub = hubs[0];
    const peer = peers[0];
    if (hub && peer) {
      map.set(hub.ip, {
        node: hub,
        x: CENTER_X - 150,
        y: CENTER_Y,
        radius: getNodeRadius("hub"),
      });
      map.set(peer.ip, {
        node: peer,
        x: CENTER_X + 150,
        y: CENTER_Y,
        radius: getNodeRadius("peer"),
      });
      return { map, showPeerRing: false, showExternalRing: false };
    }
  }

  // Symmetric left/right spoke layout: 1 hub + 2 peers + no externals
  if (hubs.length === 1 && peers.length === 2 && externals.length === 0) {
    const hub = hubs[0];
    const leftPeer = peers[0];
    const rightPeer = peers[1];
    if (hub && leftPeer && rightPeer) {
      map.set(hub.ip, {
        node: hub,
        x: CENTER_X,
        y: CENTER_Y,
        radius: getNodeRadius("hub"),
      });
      map.set(leftPeer.ip, {
        node: leftPeer,
        x: CENTER_X - 220,
        y: CENTER_Y,
        radius: getNodeRadius("peer"),
      });
      map.set(rightPeer.ip, {
        node: rightPeer,
        x: CENTER_X + 220,
        y: CENTER_Y,
        radius: getNodeRadius("peer"),
      });
      return { map, showPeerRing: false, showExternalRing: false };
    }
  }

  hubs.forEach((node, idx) => {
    const offsetX = hubs.length === 1 ? 0 : (idx - (hubs.length - 1) / 2) * 76;
    map.set(node.ip, {
      node,
      x: CENTER_X + offsetX,
      y: CENTER_Y,
      radius: getNodeRadius("hub"),
    });
  });

  const peerStep = peers.length > 0 ? (Math.PI * 2) / peers.length : 0;
  // Offset even spoke counts so no node sits directly below the hub at 6 o'clock
  const peerPhase =
    peers.length > 0 && peers.length % 2 === 0
      ? -Math.PI / 2 + Math.PI / peers.length
      : -Math.PI / 2;

  peers.forEach((node, idx) => {
    const angle = peerPhase + idx * peerStep;
    const ringFactor = peers.length > 10 && idx % 2 === 1 ? 1.16 : 1;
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

  return {
    map,
    showPeerRing: peers.length > 0,
    showExternalRing: externals.length > 0,
  };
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
  const curveOffset = hasReverse ? Math.min(72, Math.max(46, dist * 0.22)) : 14;

  const startX = src.x + ux * (src.radius + 5);
  const startY = src.y + uy * (src.radius + 5);
  const endX = dst.x - ux * (dst.radius + 9);
  const endY = dst.y - uy * (dst.radius + 9);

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
  selectedEdgeKey,
  onSelectIp,
  onSelectEdge,
}: TopologyGraphProps) {
  const [hoveredEdgeKey, setHoveredEdgeKey] = useState<string | null>(null);
  const [hoveredNodeIp, setHoveredNodeIp] = useState<string | null>(null);
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [dragging, setDragging] = useState(false);

  const dragStartRef = useRef<{
    clientX: number;
    clientY: number;
    origX: number;
    origY: number;
  } | null>(null);
  const didDragRef = useRef(false);
  const svgRef = useRef<SVGSVGElement | null>(null);

  const nodes = topology?.nodes ?? [];
  const edges = topology?.edges ?? [];

  const {
    map: positionedMap,
    showPeerRing,
    showExternalRing,
  } = useMemo(() => layoutNodes(nodes), [nodes]);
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
      const strokeWidth = 1.5 + (edgeLog / maxLog) * 2.1;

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

  const hoveredEdgeObj = hoveredEdgeKey
    ? (positionedEdges.find((e) => e.key === hoveredEdgeKey) ?? null)
    : null;
  const selectedEdgeObj = selectedEdgeKey
    ? (positionedEdges.find((e) => e.key === selectedEdgeKey) ?? null)
    : null;
  const activeEdgeObj = hoveredEdgeObj ?? selectedEdgeObj;

  const hasHub = nodes.some((n) => n.role === "hub");

  function clampZoom(next: number): number {
    return Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, Number(next.toFixed(2))));
  }

  function handleResetView() {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  }

  function clearSelectionIfNotDragged() {
    if (didDragRef.current) {
      didDragRef.current = false;
      return;
    }
    onSelectIp(null);
    onSelectEdge(null);
  }

  // Convert SVG world coordinates of hovered edge midpoint into current viewport coordinates for tooltip
  const tooltipPos = hoveredEdgeObj
    ? {
        x: Math.min(
          SVG_WIDTH - 24,
          Math.max(24, CENTER_X + pan.x + (hoveredEdgeObj.midX - CENTER_X) * zoom),
        ),
        y: Math.min(
          SVG_HEIGHT - 24,
          Math.max(24, CENTER_Y + pan.y + (hoveredEdgeObj.midY - CENTER_Y) * zoom),
        ),
      }
    : null;

  return (
    <div className="rounded-xl border border-zinc-800 bg-zinc-900/70 p-5">
      {/* Top Bar */}
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-zinc-100">Traffic Topology ({range})</h2>
          <p className="mt-0.5 text-[11px] text-zinc-400">
            Hub-and-spoke flow map. Click any node or traffic pill to inspect details; drag canvas
            to pan.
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
        <div className="flex min-h-[400px] items-center justify-center text-xs text-zinc-500">
          Building traffic topology...
        </div>
      ) : nodes.length === 0 ? (
        <div className="flex min-h-[400px] items-center justify-center rounded-lg border border-dashed border-zinc-800 bg-zinc-950/50 text-xs text-zinc-500">
          No topology nodes or flow edges observed in this time window.
        </div>
      ) : (
        <div className="relative overflow-hidden rounded-xl border border-zinc-800/80 bg-zinc-950/90">
          <svg
            ref={svgRef}
            viewBox={`0 0 ${SVG_WIDTH} ${SVG_HEIGHT}`}
            className={`h-auto min-h-[400px] max-h-[600px] w-full select-none ${
              dragging ? "cursor-grabbing" : "cursor-grab"
            }`}
            role="img"
            aria-label="WireGuard traffic topology graph"
            onMouseDown={(e) => {
              if (e.button !== 0) return;
              didDragRef.current = false;
              dragStartRef.current = {
                clientX: e.clientX,
                clientY: e.clientY,
                origX: pan.x,
                origY: pan.y,
              };
              setDragging(true);
            }}
            onMouseMove={(e) => {
              const start = dragStartRef.current;
              if (!start) return;
              const dx = e.clientX - start.clientX;
              const dy = e.clientY - start.clientY;
              if (Math.hypot(dx, dy) > 4) {
                didDragRef.current = true;
              }
              const rect = svgRef.current?.getBoundingClientRect();
              const scaleX = rect && rect.width > 0 ? SVG_WIDTH / rect.width : 1;
              const scaleY = rect && rect.height > 0 ? SVG_HEIGHT / rect.height : 1;
              setPan({
                x: start.origX + dx * scaleX,
                y: start.origY + dy * scaleY,
              });
            }}
            onMouseUp={() => {
              dragStartRef.current = null;
              setDragging(false);
            }}
            onMouseLeave={() => {
              dragStartRef.current = null;
              setDragging(false);
            }}
            onClick={(e) => {
              if (e.target === e.currentTarget) {
                clearSelectionIfNotDragged();
              }
            }}
          >
            <defs>
              <pattern id="wgscope-dot-grid" width="24" height="24" patternUnits="userSpaceOnUse">
                <circle cx="12" cy="12" r="1" fill="#27272a" opacity="0.65" />
              </pattern>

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
                markerWidth="9"
                markerHeight="9"
                markerUnits="userSpaceOnUse"
                orient="auto-start-reverse"
              >
                <path d="M 1 1.5 L 9 5 L 1 8.5 z" fill="#38bdf8" opacity="0.9" />
              </marker>
              <marker
                id="arrow-active"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="9"
                markerHeight="9"
                markerUnits="userSpaceOnUse"
                orient="auto-start-reverse"
              >
                <path d="M 1 1.5 L 9 5 L 1 8.5 z" fill="#34d399" />
              </marker>
              <marker
                id="arrow-dim"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="9"
                markerHeight="9"
                markerUnits="userSpaceOnUse"
                orient="auto-start-reverse"
              >
                <path d="M 1 1.5 L 9 5 L 1 8.5 z" fill="#3f3f46" />
              </marker>
            </defs>

            {/* Static dot-grid + glow canvas backdrop */}
            <rect
              x={0}
              y={0}
              width={SVG_WIDTH}
              height={SVG_HEIGHT}
              fill="url(#wgscope-dot-grid)"
              onClick={clearSelectionIfNotDragged}
            />
            <rect
              x={0}
              y={0}
              width={SVG_WIDTH}
              height={SVG_HEIGHT}
              fill="url(#wgscope-bg-glow)"
              onClick={clearSelectionIfNotDragged}
            />

            {/* Zoom & Pan Layer */}
            <g
              transform={`translate(${CENTER_X + pan.x}, ${CENTER_Y + pan.y}) scale(${zoom}) translate(${-CENTER_X}, ${-CENTER_Y})`}
            >
              {showPeerRing && (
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

              {showExternalRing && (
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
                const isEdgeSelected = selectedEdgeKey === item.key;
                const isConnectedToFocus =
                  activeFocusIp !== null &&
                  (item.edge.src_ip === activeFocusIp || item.edge.dst_ip === activeFocusIp);
                const isDimmed =
                  hoveredEdgeKey !== null
                    ? !isEdgeHovered
                    : activeFocusIp !== null
                      ? !isConnectedToFocus
                      : selectedEdgeKey !== null
                        ? !isEdgeSelected
                        : false;

                const highlighted = isEdgeHovered || isEdgeSelected || isConnectedToFocus;
                const baseStroke = highlighted ? "#10b981" : isDimmed ? "#27272a" : "#0284c7";
                const markerId = highlighted
                  ? "url(#arrow-active)"
                  : isDimmed
                    ? "url(#arrow-dim)"
                    : "url(#arrow-default)";

                const showPill =
                  positionedEdges.length <= 14 ||
                  isEdgeHovered ||
                  isEdgeSelected ||
                  isConnectedToFocus;
                const pillLabel = formatBytes(item.edge.total_bytes);
                const pillWidth = Math.max(48, pillLabel.length * 6.4 + 14);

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
                      strokeWidth={highlighted ? item.strokeWidth + 0.6 : item.strokeWidth}
                      strokeOpacity={isDimmed ? 0.3 : highlighted ? 0.95 : 0.6}
                      strokeLinecap="round"
                      markerEnd={markerId}
                    />

                    {/* Animated dashed pulse for active traffic */}
                    {item.edge.total_bytes > 0 && !isDimmed && (
                      <path
                        d={item.d}
                        fill="none"
                        stroke={highlighted ? "#6ee7b7" : "#38bdf8"}
                        strokeWidth={Math.max(1.2, Math.min(2.2, item.strokeWidth * 0.52))}
                        strokeDasharray="5 11"
                        strokeLinecap="round"
                        opacity={highlighted ? 0.95 : 0.68}
                        pointerEvents="none"
                      >
                        <animate
                          attributeName="stroke-dashoffset"
                          from="32"
                          to="0"
                          dur={highlighted ? "1.1s" : "1.8s"}
                          repeatCount="indefinite"
                        />
                      </path>
                    )}

                    {/* Wide invisible hit target for easy hover & click selection */}
                    <path
                      d={item.d}
                      fill="none"
                      stroke="transparent"
                      strokeWidth={16}
                      className="cursor-pointer"
                      onMouseDown={(e) => e.stopPropagation()}
                      onClick={(e) => {
                        e.stopPropagation();
                        onSelectIp(null);
                        onSelectEdge(isEdgeSelected ? null : item.key);
                      }}
                    />

                    {/* Inline Edge Traffic Pill */}
                    {showPill && (
                      <g
                        transform={`translate(${item.midX.toFixed(1)}, ${item.midY.toFixed(1)})`}
                        className="cursor-pointer"
                        opacity={isDimmed ? 0.28 : 1}
                        onMouseDown={(e) => e.stopPropagation()}
                        onClick={(e) => {
                          e.stopPropagation();
                          onSelectIp(null);
                          onSelectEdge(isEdgeSelected ? null : item.key);
                        }}
                      >
                        <rect
                          x={-pillWidth / 2}
                          y={-9.5}
                          width={pillWidth}
                          height={19}
                          rx={9.5}
                          fill={highlighted ? "#062c22" : "rgba(9, 9, 11, 0.92)"}
                          stroke={highlighted ? "#10b981" : "#27272a"}
                          strokeWidth={1}
                        />
                        <text
                          y={3.2}
                          textAnchor="middle"
                          className={`font-mono text-[9.5px] font-medium ${
                            highlighted ? "fill-emerald-300" : "fill-zinc-300"
                          }`}
                        >
                          {pillLabel}
                        </text>
                      </g>
                    )}
                  </g>
                );
              })}

              {/* Nodes */}
              {positionedList.map(({ node, x, y, radius }) => {
                const isSelected = selectedIp === node.ip;
                const isHovered = hoveredNodeIp === node.ip;
                const isNodeOnActiveEdge =
                  activeEdgeObj !== null &&
                  (node.ip === activeEdgeObj.edge.src_ip || node.ip === activeEdgeObj.edge.dst_ip);
                const isDimmed =
                  (activeFocusIp !== null && !connectedIps.has(node.ip) && !isHovered) ||
                  (activeFocusIp === null &&
                    activeEdgeObj !== null &&
                    !isNodeOnActiveEdge &&
                    !isHovered);

                const peerColors = getPeerColors(node);
                const placeAbove = node.role !== "hub" && y < CENTER_Y - 25;
                const cardHeight = 28;
                const rectY = placeAbove ? -(radius + 12 + cardHeight) : radius + 12;
                const displayAlias = truncateLabel(node.alias || node.ip, 18);
                const maxChars = Math.max(displayAlias.length, node.ip.length);
                const cardWidth = Math.max(92, Math.min(148, maxChars * 6.8 + 18));

                return (
                  <g
                    key={node.ip}
                    transform={`translate(${x.toFixed(1)}, ${y.toFixed(1)})`}
                    className="cursor-pointer"
                    opacity={isDimmed ? 0.32 : 1}
                    onMouseDown={(e) => e.stopPropagation()}
                    onMouseEnter={() => setHoveredNodeIp(node.ip)}
                    onMouseLeave={() => setHoveredNodeIp(null)}
                    onClick={(e) => {
                      e.stopPropagation();
                      onSelectEdge(null);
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

                    {/* Outward Non-Overlapping Alias & IP Label Card */}
                    <g>
                      <rect
                        x={-cardWidth / 2}
                        y={rectY}
                        width={cardWidth}
                        height={cardHeight}
                        rx={6}
                        fill="rgba(9, 9, 11, 0.88)"
                        stroke={isSelected ? "rgba(52, 211, 153, 0.45)" : "#27272a"}
                        strokeWidth={1}
                      />
                      <text
                        y={rectY + 11.5}
                        textAnchor="middle"
                        className="fill-zinc-100 text-[10.5px] font-semibold"
                      >
                        {displayAlias}
                      </text>
                      <text
                        y={rectY + 22.5}
                        textAnchor="middle"
                        className="fill-zinc-400 font-mono text-[9.5px]"
                      >
                        {node.ip}
                      </text>
                    </g>
                  </g>
                );
              })}
            </g>
          </svg>

          {/* Compact Zoom / Pan Controls */}
          <div className="absolute right-3 bottom-3 z-10 flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-950/90 p-1 shadow-lg backdrop-blur">
            <button
              type="button"
              onClick={() => setZoom((z) => clampZoom(z - 0.2))}
              disabled={zoom <= MIN_ZOOM}
              title="Zoom out"
              aria-label="Zoom out"
              className="rounded p-1.5 text-zinc-400 transition hover:bg-zinc-800 hover:text-zinc-100 disabled:opacity-40"
            >
              <ZoomOut className="h-3.5 w-3.5" />
            </button>
            <span className="min-w-[38px] text-center font-mono text-[10px] text-zinc-400">
              {Math.round(zoom * 100)}%
            </span>
            <button
              type="button"
              onClick={() => setZoom((z) => clampZoom(z + 0.2))}
              disabled={zoom >= MAX_ZOOM}
              title="Zoom in"
              aria-label="Zoom in"
              className="rounded p-1.5 text-zinc-400 transition hover:bg-zinc-800 hover:text-zinc-100 disabled:opacity-40"
            >
              <ZoomIn className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={handleResetView}
              disabled={zoom === 1 && pan.x === 0 && pan.y === 0}
              title="Reset view"
              aria-label="Reset view"
              className="rounded p-1.5 text-zinc-400 transition hover:bg-zinc-800 hover:text-zinc-100 disabled:opacity-40"
            >
              <Maximize2 className="h-3.5 w-3.5" />
            </button>
          </div>

          {/* Edge Hover Tooltip */}
          {hoveredEdgeObj && tooltipPos && (
            <div
              className="pointer-events-none absolute z-20 w-64 rounded-lg border border-zinc-700 bg-zinc-950/95 p-3 text-[11px] shadow-2xl backdrop-blur"
              style={{
                left:
                  tooltipPos.x > SVG_WIDTH * 0.62
                    ? undefined
                    : `${Math.max(2, (tooltipPos.x / SVG_WIDTH) * 100)}%`,
                right:
                  tooltipPos.x > SVG_WIDTH * 0.62
                    ? `${Math.max(2, ((SVG_WIDTH - tooltipPos.x) / SVG_WIDTH) * 100)}%`
                    : undefined,
                top:
                  tooltipPos.y > SVG_HEIGHT * 0.65
                    ? undefined
                    : `${Math.max(4, (tooltipPos.y / SVG_HEIGHT) * 100)}%`,
                bottom:
                  tooltipPos.y > SVG_HEIGHT * 0.65
                    ? `${Math.max(4, ((SVG_HEIGHT - tooltipPos.y) / SVG_HEIGHT) * 100)}%`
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
                    Total ({hoveredEdgeObj.edge.flow_count}{" "}
                    {hoveredEdgeObj.edge.flow_count === 1 ? "flow" : "flows"})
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
    </div>
  );
}
