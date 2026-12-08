import { Maximize2, ZoomIn, ZoomOut } from "lucide-react";
import { useMemo, useRef, useState } from "react";
import type { FlowRange, FlowTopologyResponse, TopologyEdge, TopologyNode } from "../api/types.ts";
import { useTheme } from "../hooks/useTheme.tsx";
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

interface PositionedSubnet {
  key: string;
  cidr: string;
  peerIp: string;
  x1: number;
  y1: number;
  x2: number;
  y2: number;
  width: number;
  dirX: number;
}

interface RoutedGuideLink {
  key: string;
  peerIp: string;
  hostIp: string;
  subnetCidr: string | null;
  x1: number;
  y1: number;
  x2: number;
  y2: number;
}

interface Obstacle {
  x: number;
  y: number;
  rx: number;
  ry: number;
  ip?: string;
}

interface NodeLabelInfo {
  title: string;
  subtitle: string | null;
  isExternalWithoutAlias: boolean;
  cardWidth: number;
  cardHeight: number;
  rectY: number;
}

interface GraphPalette {
  dotGrid: string;
  glowInner: string;
  glowMid: string;
  glowOuter: string;
  peerRing: string;
  externalRing: string;
  centerPlaceholderFill: string;
  centerPlaceholderStroke: string;
  arrowDefault: string;
  arrowActive: string;
  arrowDim: string;
  edgeDefault: string;
  edgeActive: string;
  edgeDim: string;
  pulseDefault: string;
  pulseActive: string;
  pillFill: string;
  pillStroke: string;
  pillText: string;
  pillActiveFill: string;
  pillActiveStroke: string;
  pillActiveText: string;
  hubOuterFill: string;
  hubOuterStroke: string;
  hubFill: string;
  hubStroke: string;
  hubText: string;
  extFill: string;
  extStroke: string;
  extDot: string;
  routedHostFill: string;
  routedHostStroke: string;
  routedHostDot: string;
  subnetLine: string;
  subnetFill: string;
  subnetStroke: string;
  subnetText: string;
  labelFill: string;
  labelStroke: string;
  labelSelectedStroke: string;
  labelAlias: string;
  labelIp: string;
  selectionRing: string;
  hoverRing: string;
}

const DARK_PALETTE: GraphPalette = {
  dotGrid: "#27272a",
  glowInner: "rgba(16, 185, 129, 0.08)",
  glowMid: "rgba(6, 182, 212, 0.03)",
  glowOuter: "rgba(9, 9, 11, 0)",
  peerRing: "#27272a",
  externalRing: "#1f2937",
  centerPlaceholderFill: "#18181b",
  centerPlaceholderStroke: "#27272a",
  arrowDefault: "#38bdf8",
  arrowActive: "#34d399",
  arrowDim: "#3f3f46",
  edgeDefault: "#0284c7",
  edgeActive: "#10b981",
  edgeDim: "#27272a",
  pulseDefault: "#38bdf8",
  pulseActive: "#6ee7b7",
  pillFill: "rgba(9, 9, 11, 0.92)",
  pillStroke: "#27272a",
  pillText: "#d4d4d8",
  pillActiveFill: "#062c22",
  pillActiveStroke: "#10b981",
  pillActiveText: "#6ee7b7",
  hubOuterFill: "rgba(6, 182, 212, 0.12)",
  hubOuterStroke: "rgba(34, 211, 238, 0.35)",
  hubFill: "#082f49",
  hubStroke: "#22d3ee",
  hubText: "#a5f3fc",
  extFill: "#1e1b4b",
  extStroke: "#818cf8",
  extDot: "#a5b4fc",
  routedHostFill: "#042f2e",
  routedHostStroke: "#14b8a6",
  routedHostDot: "#2dd4bf",
  subnetLine: "#14b8a6",
  subnetFill: "rgba(4, 47, 46, 0.92)",
  subnetStroke: "#0d9488",
  subnetText: "#5eead4",
  labelFill: "rgba(19, 19, 22, 0.9)",
  labelStroke: "#27272a",
  labelSelectedStroke: "rgba(52, 211, 153, 0.55)",
  labelAlias: "#f4f4f5",
  labelIp: "#a1a1aa",
  selectionRing: "#34d399",
  hoverRing: "#38bdf8",
};

const LIGHT_PALETTE: GraphPalette = {
  dotGrid: "#cbd5e1",
  glowInner: "rgba(16, 185, 129, 0.06)",
  glowMid: "rgba(2, 132, 199, 0.025)",
  glowOuter: "rgba(248, 250, 252, 0)",
  peerRing: "#cbd5e1",
  externalRing: "#e2e8f0",
  centerPlaceholderFill: "#f1f5f9",
  centerPlaceholderStroke: "#cbd5e1",
  arrowDefault: "#0284c7",
  arrowActive: "#059669",
  arrowDim: "#cbd5e1",
  edgeDefault: "#0284c7",
  edgeActive: "#059669",
  edgeDim: "#cbd5e1",
  pulseDefault: "#38bdf8",
  pulseActive: "#10b981",
  pillFill: "rgba(255, 255, 255, 0.96)",
  pillStroke: "#cbd5e1",
  pillText: "#0f172a",
  pillActiveFill: "#ecfdf5",
  pillActiveStroke: "#059669",
  pillActiveText: "#065f46",
  hubOuterFill: "rgba(2, 132, 199, 0.1)",
  hubOuterStroke: "rgba(2, 132, 199, 0.35)",
  hubFill: "#e0f2fe",
  hubStroke: "#0284c7",
  hubText: "#0369a1",
  extFill: "#eef2ff",
  extStroke: "#6366f1",
  extDot: "#6366f1",
  routedHostFill: "#f0fdfa",
  routedHostStroke: "#0d9488",
  routedHostDot: "#0d9488",
  subnetLine: "#0d9488",
  subnetFill: "rgba(240, 253, 250, 0.96)",
  subnetStroke: "#14b8a6",
  subnetText: "#0f766e",
  labelFill: "rgba(255, 255, 255, 0.95)",
  labelStroke: "#cbd5e1",
  labelSelectedStroke: "rgba(5, 150, 105, 0.65)",
  labelAlias: "#0f172a",
  labelIp: "#475569",
  selectionRing: "#059669",
  hoverRing: "#0284c7",
};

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

function getPeerColors(
  node: TopologyNode,
  isDark: boolean,
): {
  fill: string;
  stroke: string;
  dot: string;
  ring: string;
} {
  if (!node.enabled) {
    return isDark
      ? {
          fill: "#272013",
          stroke: "#f59e0b",
          dot: "#fbbf24",
          ring: "rgba(245, 158, 11, 0.25)",
        }
      : {
          fill: "#fef3c7",
          stroke: "#d97706",
          dot: "#d97706",
          ring: "rgba(217, 119, 6, 0.14)",
        };
  }
  if (node.online) {
    return isDark
      ? {
          fill: "#062c22",
          stroke: "#10b981",
          dot: "#34d399",
          ring: "rgba(16, 185, 129, 0.3)",
        }
      : {
          fill: "#ecfdf5",
          stroke: "#059669",
          dot: "#059669",
          ring: "rgba(5, 150, 105, 0.14)",
        };
  }
  return isDark
    ? {
        fill: "#18181b",
        stroke: "#71717a",
        dot: "#71717a",
        ring: "rgba(113, 113, 122, 0.18)",
      }
    : {
        fill: "#f1f5f9",
        stroke: "#94a3b8",
        dot: "#94a3b8",
        ring: "rgba(148, 163, 184, 0.18)",
      };
}

function getNodeLabelInfo(node: TopologyNode, y: number, radius: number): NodeLabelInfo {
  const isExternalWithoutAlias =
    node.role === "external" && (!node.alias || node.alias === node.ip);
  const viaLabel = node.routed_via_alias || node.routed_via_ip;

  const title = isExternalWithoutAlias ? node.ip : truncateLabel(node.alias || node.ip, 18);
  const subtitle = isExternalWithoutAlias
    ? viaLabel
      ? `via ${truncateLabel(viaLabel, 14)}`
      : null
    : node.ip;

  const cardHeight = subtitle ? 28 : 20;
  const maxChars = Math.max(title.length, subtitle?.length ?? 0);
  const cardWidth = Math.max(92, Math.min(152, maxChars * 6.8 + 18));
  const placeAbove = node.role !== "hub" && y < CENTER_Y - 25;
  const rectY = placeAbove ? -(radius + 10 + cardHeight) : radius + 10;

  return {
    title,
    subtitle,
    isExternalWithoutAlias,
    cardWidth,
    cardHeight,
    rectY,
  };
}

function buildHorizontalConnectorPath(x1: number, y1: number, x2: number, y2: number): string {
  if (Math.abs(y2 - y1) < 1) {
    return `M ${x1.toFixed(1)} ${y1.toFixed(1)} L ${x2.toFixed(1)} ${y2.toFixed(1)}`;
  }
  const midX = (x1 + x2) / 2;
  return `M ${x1.toFixed(1)} ${y1.toFixed(1)} C ${midX.toFixed(1)} ${y1.toFixed(1)} ${midX.toFixed(1)} ${y2.toFixed(1)} ${x2.toFixed(1)} ${y2.toFixed(1)}`;
}

function computeTopologyLayout(nodes: TopologyNode[]): {
  map: Map<string, PositionedNode>;
  subnets: PositionedSubnet[];
  guides: RoutedGuideLink[];
  peerRadius: number;
  showPeerRing: boolean;
  showExternalRing: boolean;
} {
  const map = new Map<string, PositionedNode>();
  const subnets: PositionedSubnet[] = [];
  const guides: RoutedGuideLink[] = [];

  const hubs = nodes.filter((n) => n.role === "hub");
  const peers = nodes.filter((n) => n.role === "peer");
  const peerIpSet = new Set(peers.map((p) => p.ip));
  const externals = nodes.filter((n) => n.role === "external");
  const routedExternals = externals.filter(
    (n) => n.routed_via_ip && peerIpSet.has(n.routed_via_ip),
  );
  const otherExternals = externals.filter(
    (n) => !n.routed_via_ip || !peerIpSet.has(n.routed_via_ip),
  );

  const hasSubnetExtensions =
    peers.some((p) => p.enabled && p.routed_subnets.length > 0) || routedExternals.length > 0;
  const peerRadius = hasSubnetExtensions ? 158 : PEER_RADIUS;

  let usedSymmetricPeers = false;

  // Clean horizontal two-node layout: 1 hub + 1 peer + no unattributed externals
  if (hubs.length === 1 && peers.length === 1 && otherExternals.length === 0) {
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
      usedSymmetricPeers = true;
    }
  } else if (hubs.length === 1 && peers.length === 2 && otherExternals.length === 0) {
    // Symmetric left/right spoke layout: 1 hub + 2 peers + no unattributed externals
    const hub = hubs[0];
    const leftPeer = peers[0];
    const rightPeer = peers[1];
    const symmetricOffset = hasSubnetExtensions ? 185 : 200;
    if (hub && leftPeer && rightPeer) {
      map.set(hub.ip, {
        node: hub,
        x: CENTER_X,
        y: CENTER_Y,
        radius: getNodeRadius("hub"),
      });
      map.set(leftPeer.ip, {
        node: leftPeer,
        x: CENTER_X - symmetricOffset,
        y: CENTER_Y,
        radius: getNodeRadius("peer"),
      });
      map.set(rightPeer.ip, {
        node: rightPeer,
        x: CENTER_X + symmetricOffset,
        y: CENTER_Y,
        radius: getNodeRadius("peer"),
      });
      usedSymmetricPeers = true;
    }
  }

  if (!usedSymmetricPeers) {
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
        x: CENTER_X + Math.cos(angle) * peerRadius * ringFactor,
        y: CENTER_Y + Math.sin(angle) * peerRadius * ringFactor,
        radius: getNodeRadius("peer"),
      });
    });
  }

  // Group routed LAN hosts by their Subnet Router gateway peer
  const routedByGw = new Map<string, TopologyNode[]>();
  for (const host of routedExternals) {
    const gwIp = host.routed_via_ip!;
    const list = routedByGw.get(gwIp) ?? [];
    list.push(host);
    routedByGw.set(gwIp, list);
  }

  const hostRadius = getNodeRadius("external");
  for (const peer of peers) {
    const gw = map.get(peer.ip);
    if (!gw) continue;

    const hosts = routedByGw.get(peer.ip) ?? [];
    const dirX = Math.abs(gw.x - CENTER_X) < 12 ? 1 : gw.x > CENTER_X ? 1 : -1;

    if (peer.enabled && peer.routed_subnets.length > 0) {
      const hostsBySubnet = new Map<string, TopologyNode[]>();
      const orphanHosts: TopologyNode[] = [];
      for (const host of hosts) {
        if (host.routed_via_subnet && peer.routed_subnets.includes(host.routed_via_subnet)) {
          const list = hostsBySubnet.get(host.routed_via_subnet) ?? [];
          list.push(host);
          hostsBySubnet.set(host.routed_via_subnet, list);
        } else {
          orphanHosts.push(host);
        }
      }

      const rows = peer.routed_subnets.map((cidr) => {
        const subnetHosts = hostsBySubnet.get(cidr) ?? [];
        return {
          cidr,
          hosts: subnetHosts,
          slotHeight: Math.max(36, subnetHosts.length * 82),
        };
      });

      const totalHeight =
        rows.reduce((sum, r) => sum + r.slotHeight, 0) + Math.max(0, rows.length - 1) * 12;
      let cursorY = gw.y - totalHeight / 2;

      for (const row of rows) {
        const subY = cursorY + row.slotHeight / 2;
        cursorY += row.slotHeight + 12;
        const width = Math.max(96, row.cidr.length * 6.4 + 26);
        const subX = gw.x + dirX * (gw.radius + 26 + width / 2);

        subnets.push({
          key: `${peer.ip}::${row.cidr}`,
          cidr: row.cidr,
          peerIp: peer.ip,
          x1: gw.x + dirX * (gw.radius + 4),
          y1: gw.y,
          x2: subX,
          y2: subY,
          width,
          dirX,
        });

        row.hosts.forEach((host, hIdx) => {
          const hostX = subX + dirX * (width / 2 + 58);
          const hostY = subY + (hIdx - (row.hosts.length - 1) / 2) * 82;
          map.set(host.ip, {
            node: host,
            x: hostX,
            y: hostY,
            radius: hostRadius,
          });
          guides.push({
            key: `${peer.ip}~>${host.ip}`,
            peerIp: peer.ip,
            hostIp: host.ip,
            subnetCidr: row.cidr,
            x1: subX + dirX * (width / 2),
            y1: subY,
            x2: hostX - dirX * (hostRadius + 3),
            y2: hostY,
          });
        });
      }

      if (orphanHosts.length > 0) {
        const orphanCenterY = cursorY + ((orphanHosts.length - 1) * 82) / 2 + 24;
        orphanHosts.forEach((host, idx) => {
          const hostX = gw.x + dirX * 140;
          const hostY = orphanCenterY + (idx - (orphanHosts.length - 1) / 2) * 82;
          map.set(host.ip, {
            node: host,
            x: hostX,
            y: hostY,
            radius: hostRadius,
          });
          guides.push({
            key: `${peer.ip}~>${host.ip}`,
            peerIp: peer.ip,
            hostIp: host.ip,
            subnetCidr: null,
            x1: gw.x + dirX * (gw.radius + 4),
            y1: gw.y,
            x2: hostX - dirX * (hostRadius + 3),
            y2: hostY,
          });
        });
      }
    } else if (hosts.length > 0) {
      hosts.forEach((host, idx) => {
        const hostX = gw.x + dirX * 140;
        const hostY = gw.y + (idx - (hosts.length - 1) / 2) * 82;
        map.set(host.ip, {
          node: host,
          x: hostX,
          y: hostY,
          radius: hostRadius,
        });
        guides.push({
          key: `${peer.ip}~>${host.ip}`,
          peerIp: peer.ip,
          hostIp: host.ip,
          subnetCidr: null,
          x1: gw.x + dirX * (gw.radius + 4),
          y1: gw.y,
          x2: hostX - dirX * (hostRadius + 3),
          y2: hostY,
        });
      });
    }
  }

  const extStep = otherExternals.length > 0 ? (Math.PI * 2) / otherExternals.length : 0;
  const extPhase = -Math.PI / 4;
  otherExternals.forEach((node, idx) => {
    const angle = extPhase + idx * extStep;
    map.set(node.ip, {
      node,
      x: CENTER_X + Math.cos(angle) * EXTERNAL_RX,
      y: CENTER_Y + Math.sin(angle) * EXTERNAL_RY,
      radius: hostRadius,
    });
  });

  return {
    map,
    subnets,
    guides,
    peerRadius,
    showPeerRing: !usedSymmetricPeers && peers.length > 0,
    showExternalRing: otherExternals.length > 0,
  };
}

function minClearanceForOffset(
  startX: number,
  startY: number,
  endX: number,
  endY: number,
  nx: number,
  ny: number,
  curveOffset: number,
  obstacles: Obstacle[],
): number {
  if (obstacles.length === 0) return Infinity;
  const ctrlX = (startX + endX) / 2 + nx * curveOffset;
  const ctrlY = (startY + endY) / 2 + ny * curveOffset;
  let minClearance = Infinity;
  const samples = [0.2, 0.35, 0.5, 0.65, 0.8];
  for (const t of samples) {
    const omt = 1 - t;
    const px = omt * omt * startX + 2 * omt * t * ctrlX + t * t * endX;
    const py = omt * omt * startY + 2 * omt * t * ctrlY + t * t * endY;
    for (const obs of obstacles) {
      const dx = (px - obs.x) / obs.rx;
      const dy = (py - obs.y) / obs.ry;
      const d = Math.hypot(dx, dy);
      if (d < minClearance) {
        minClearance = d;
      }
    }
  }
  return minClearance;
}

function buildEdgePath(
  src: PositionedNode,
  dst: PositionedNode,
  hasReverse: boolean,
  obstacles: Obstacle[],
): { d: string; midX: number; midY: number } {
  const dx = dst.x - src.x;
  const dy = dst.y - src.y;
  const dist = Math.hypot(dx, dy) || 1;
  const ux = dx / dist;
  const uy = dy / dist;

  // Normal vector for curve bowing when bidirectional or routing around intermediate obstacles
  const nx = -uy;
  const ny = ux;

  const startX = src.x + ux * (src.radius + 5);
  const startY = src.y + uy * (src.radius + 5);
  const endX = dst.x - ux * (dst.radius + 9);
  const endY = dst.y - uy * (dst.radius + 9);

  const relevantObstacles = obstacles.filter((o) => o.ip !== src.node.ip && o.ip !== dst.node.ip);

  let chosenOffset: number;
  if (hasReverse) {
    const baseOffset = Math.min(72, Math.max(46, dist * 0.22));
    const candidates = [baseOffset, baseOffset + 24, baseOffset + 48];
    chosenOffset = candidates[0];
    let bestClearance = -1;
    for (const candidate of candidates) {
      const clearance = minClearanceForOffset(
        startX,
        startY,
        endX,
        endY,
        nx,
        ny,
        candidate,
        relevantObstacles,
      );
      if (clearance >= 1.0) {
        chosenOffset = candidate;
        break;
      }
      if (clearance > bestClearance) {
        bestClearance = clearance;
        chosenOffset = candidate;
      }
    }
  } else {
    const candidates = [16, -16, 46, -46, 78, -78, 112, -112];
    chosenOffset = candidates[0];
    let bestClearance = -1;
    for (const candidate of candidates) {
      const clearance = minClearanceForOffset(
        startX,
        startY,
        endX,
        endY,
        nx,
        ny,
        candidate,
        relevantObstacles,
      );
      if (clearance >= 1.15) {
        chosenOffset = candidate;
        break;
      }
      if (clearance > bestClearance) {
        bestClearance = clearance;
        chosenOffset = candidate;
      }
    }
  }

  const ctrlX = (startX + endX) / 2 + nx * chosenOffset;
  const ctrlY = (startY + endY) / 2 + ny * chosenOffset;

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
  const { resolvedTheme } = useTheme();
  const isDark = resolvedTheme === "dark";
  const palette = isDark ? DARK_PALETTE : LIGHT_PALETTE;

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
    subnets: positionedSubnets,
    guides: routedGuideLinks,
    peerRadius,
    showPeerRing,
    showExternalRing,
  } = useMemo(() => computeTopologyLayout(nodes), [nodes]);
  const positionedList = useMemo(() => Array.from(positionedMap.values()), [positionedMap]);

  const positionedEdges = useMemo<PositionedEdge[]>(() => {
    if (edges.length === 0) return [];
    const pairSet = new Set(edges.map((e) => `${e.src_ip}->${e.dst_ip}`));
    const maxLog = edges.reduce(
      (max, e) => Math.max(max, Math.log10(Math.max(1, e.total_bytes) + 1)),
      1,
    );

    const obstacles: Obstacle[] = [
      ...positionedList.map((item) => ({
        x: item.x,
        y: item.y,
        rx: item.radius + 22,
        ry: item.radius + 22,
        ip: item.node.ip,
      })),
      ...positionedSubnets.map((sub) => ({
        x: sub.x2,
        y: sub.y2,
        rx: sub.width / 2 + 16,
        ry: 22,
      })),
    ];

    const results: PositionedEdge[] = [];
    for (const edge of edges) {
      const src = positionedMap.get(edge.src_ip);
      const dst = positionedMap.get(edge.dst_ip);
      if (!src || !dst || src.node.ip === dst.node.ip) continue;

      const hasReverse = pairSet.has(`${edge.dst_ip}->${edge.src_ip}`);
      const { d, midX, midY } = buildEdgePath(src, dst, hasReverse, obstacles);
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
  }, [edges, positionedList, positionedMap, positionedSubnets]);

  const fitTransform = useMemo(() => {
    let minX = CENTER_X;
    let maxX = CENTER_X;
    let minY = CENTER_Y;
    let maxY = CENTER_Y;

    if (showPeerRing) {
      minX = Math.min(minX, CENTER_X - peerRadius);
      maxX = Math.max(maxX, CENTER_X + peerRadius);
      minY = Math.min(minY, CENTER_Y - peerRadius);
      maxY = Math.max(maxY, CENTER_Y + peerRadius);
    }
    if (showExternalRing) {
      minX = Math.min(minX, CENTER_X - EXTERNAL_RX);
      maxX = Math.max(maxX, CENTER_X + EXTERNAL_RX);
      minY = Math.min(minY, CENTER_Y - EXTERNAL_RY);
      maxY = Math.max(maxY, CENTER_Y + EXTERNAL_RY);
    }

    for (const { node, x, y, radius } of positionedList) {
      const label = getNodeLabelInfo(node, y, radius);
      minX = Math.min(minX, x - radius - 8, x - label.cardWidth / 2);
      maxX = Math.max(maxX, x + radius + 8, x + label.cardWidth / 2);
      minY = Math.min(minY, y - radius - 8, y + label.rectY);
      maxY = Math.max(maxY, y + radius + 8, y + label.rectY + label.cardHeight);
    }

    for (const sub of positionedSubnets) {
      minX = Math.min(minX, sub.x2 - sub.width / 2);
      maxX = Math.max(maxX, sub.x2 + sub.width / 2);
      minY = Math.min(minY, sub.y2 - 14);
      maxY = Math.max(maxY, sub.y2 + 14);
    }

    for (const edge of positionedEdges) {
      minX = Math.min(minX, edge.midX - 44);
      maxX = Math.max(maxX, edge.midX + 44);
      minY = Math.min(minY, edge.midY - 18);
      maxY = Math.max(maxY, edge.midY + 18);
    }

    const worldMinX = Math.min(0, minX - 28);
    const worldMaxX = Math.max(SVG_WIDTH, maxX + 28);
    const worldMinY = Math.min(0, minY - 28);
    const worldMaxY = Math.max(SVG_HEIGHT, maxY + 28);

    const baseScale = Math.min(
      SVG_WIDTH / (worldMaxX - worldMinX),
      SVG_HEIGHT / (worldMaxY - worldMinY),
    );
    const worldCenterX = (worldMinX + worldMaxX) / 2;
    const worldCenterY = (worldMinY + worldMaxY) / 2;

    return { baseScale, worldCenterX, worldCenterY };
  }, [
    peerRadius,
    positionedEdges,
    positionedList,
    positionedSubnets,
    showExternalRing,
    showPeerRing,
  ]);

  const activeFocusIp = hoveredNodeIp ?? selectedIp;
  const activeFocusNode = activeFocusIp ? (positionedMap.get(activeFocusIp)?.node ?? null) : null;
  const connectedIps = useMemo(() => {
    const set = new Set<string>();
    if (!activeFocusIp) return set;
    set.add(activeFocusIp);
    for (const e of edges) {
      if (e.src_ip === activeFocusIp) set.add(e.dst_ip);
      if (e.dst_ip === activeFocusIp) set.add(e.src_ip);
    }
    if (activeFocusNode?.routed_via_ip) {
      set.add(activeFocusNode.routed_via_ip);
    }
    for (const n of nodes) {
      if (n.routed_via_ip === activeFocusIp) {
        set.add(n.ip);
      }
    }
    return set;
  }, [activeFocusIp, activeFocusNode, edges, nodes]);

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
  const effectiveScale = zoom * fitTransform.baseScale;
  const tooltipPos = hoveredEdgeObj
    ? {
        x: Math.min(
          SVG_WIDTH - 24,
          Math.max(
            24,
            CENTER_X + pan.x + (hoveredEdgeObj.midX - fitTransform.worldCenterX) * effectiveScale,
          ),
        ),
        y: Math.min(
          SVG_HEIGHT - 24,
          Math.max(
            24,
            CENTER_Y + pan.y + (hoveredEdgeObj.midY - fitTransform.worldCenterY) * effectiveScale,
          ),
        ),
      }
    : null;

  return (
    <div className="rounded-xl border border-subtle bg-surface p-5 shadow-xs dark:shadow-none">
      {/* Top Bar */}
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-primary">Traffic Topology ({range})</h2>
          <p className="mt-0.5 text-[11px] text-secondary">
            Hub-and-spoke flow map. Click any node or traffic pill to inspect details; drag canvas
            to pan.
          </p>
        </div>

        {/* Legend */}
        <div className="flex flex-wrap items-center gap-3 text-[11px] text-secondary">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full border border-sky-500 bg-sky-500/20" />
            wg0 Hub
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full border border-emerald-500 bg-emerald-500/20" />
            Online Peer
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full border border-strong bg-surface-subtle" />
            Offline
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full border border-amber-500 bg-amber-500/20" />
            Disabled
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm border border-indigo-500 bg-indigo-500/20" />
            External / LAN
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full border border-teal-500 bg-teal-500/20" />
            Subnet Route
          </span>
        </div>
      </div>

      {loading && nodes.length === 0 ? (
        <div className="flex min-h-[400px] items-center justify-center text-xs text-muted">
          Building traffic topology...
        </div>
      ) : nodes.length === 0 ? (
        <div className="flex min-h-[400px] items-center justify-center rounded-lg border border-dashed border-subtle bg-surface-subtle text-xs text-muted">
          No topology nodes or flow edges observed in this time window.
        </div>
      ) : (
        <div className="relative overflow-hidden rounded-xl border border-subtle bg-surface-subtle">
          <svg
            ref={svgRef}
            viewBox={`0 0 ${SVG_WIDTH} ${SVG_HEIGHT}`}
            className={`h-auto max-h-[600px] min-h-[400px] w-full select-none ${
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
                <circle
                  cx="12"
                  cy="12"
                  r="1"
                  fill={palette.dotGrid}
                  opacity={isDark ? 0.65 : 0.75}
                />
              </pattern>

              <radialGradient id="wgscope-bg-glow" cx="50%" cy="50%" r="55%">
                <stop offset="0%" stopColor={palette.glowInner} />
                <stop offset="55%" stopColor={palette.glowMid} />
                <stop offset="100%" stopColor={palette.glowOuter} />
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
                <path d="M 1 1.5 L 9 5 L 1 8.5 z" fill={palette.arrowDefault} opacity="0.9" />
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
                <path d="M 1 1.5 L 9 5 L 1 8.5 z" fill={palette.arrowActive} />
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
                <path d="M 1 1.5 L 9 5 L 1 8.5 z" fill={palette.arrowDim} />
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
              transform={`translate(${CENTER_X + pan.x}, ${CENTER_Y + pan.y}) scale(${effectiveScale}) translate(${-fitTransform.worldCenterX}, ${-fitTransform.worldCenterY})`}
            >
              {showPeerRing && (
                <circle
                  cx={CENTER_X}
                  cy={CENTER_Y}
                  r={peerRadius}
                  fill="none"
                  stroke={palette.peerRing}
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
                  stroke={palette.externalRing}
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
                  fill={palette.centerPlaceholderFill}
                  stroke={palette.centerPlaceholderStroke}
                  strokeWidth={1.5}
                  pointerEvents="none"
                />
              )}

              {/* Routed LAN Gateway Guides */}
              {routedGuideLinks.map((guide) => {
                const highlighted =
                  activeFocusIp === guide.peerIp || activeFocusIp === guide.hostIp;
                const dimmed = activeFocusIp !== null && !highlighted;
                return (
                  <path
                    key={guide.key}
                    d={buildHorizontalConnectorPath(guide.x1, guide.y1, guide.x2, guide.y2)}
                    fill="none"
                    stroke={palette.subnetLine}
                    strokeWidth={highlighted ? 1.8 : 1.2}
                    strokeDasharray="3 5"
                    opacity={dimmed ? 0.2 : highlighted ? 0.9 : 0.55}
                    pointerEvents="none"
                  />
                );
              })}

              {/* Advertised Subnet Capsules (Subnet Router) */}
              {positionedSubnets.map((sub) => {
                const highlighted =
                  activeFocusIp === sub.peerIp ||
                  (activeFocusNode?.routed_via_ip === sub.peerIp &&
                    (!activeFocusNode.routed_via_subnet ||
                      activeFocusNode.routed_via_subnet === sub.cidr));
                const dimmed =
                  activeFocusIp !== null && !highlighted && !connectedIps.has(sub.peerIp);
                const capsuleNearX = sub.x2 - sub.dirX * (sub.width / 2);
                return (
                  <g
                    key={sub.key}
                    className="cursor-pointer"
                    opacity={dimmed ? 0.28 : 1}
                    onMouseDown={(e) => e.stopPropagation()}
                    onMouseEnter={() => setHoveredNodeIp(sub.peerIp)}
                    onMouseLeave={() => setHoveredNodeIp(null)}
                    onClick={(e) => {
                      e.stopPropagation();
                      onSelectEdge(null);
                      onSelectIp(selectedIp === sub.peerIp ? null : sub.peerIp);
                    }}
                  >
                    <path
                      d={buildHorizontalConnectorPath(sub.x1, sub.y1, capsuleNearX, sub.y2)}
                      fill="none"
                      stroke={palette.subnetLine}
                      strokeWidth={highlighted ? 1.8 : 1.2}
                      strokeDasharray="4 4"
                      opacity={highlighted ? 0.95 : 0.65}
                    />
                    <g transform={`translate(${sub.x2.toFixed(1)}, ${sub.y2.toFixed(1)})`}>
                      <rect
                        x={-sub.width / 2}
                        y={-11}
                        width={sub.width}
                        height={22}
                        rx={11}
                        fill={palette.subnetFill}
                        stroke={highlighted ? palette.selectionRing : palette.subnetStroke}
                        strokeWidth={highlighted ? 1.6 : 1.1}
                      />
                      <circle
                        cx={-sub.width / 2 + 11}
                        cy={0}
                        r={2.8}
                        fill={palette.routedHostDot}
                      />
                      <text
                        x={5}
                        y={3.5}
                        textAnchor="middle"
                        fill={palette.subnetText}
                        className="font-mono text-[9.5px] font-semibold"
                      >
                        {sub.cidr}
                      </text>
                    </g>
                  </g>
                );
              })}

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
                const baseStroke = highlighted
                  ? palette.edgeActive
                  : isDimmed
                    ? palette.edgeDim
                    : palette.edgeDefault;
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
                      strokeOpacity={isDimmed ? 0.35 : highlighted ? 0.95 : 0.6}
                      strokeLinecap="round"
                      markerEnd={markerId}
                    />

                    {/* Animated dashed pulse for active traffic */}
                    {item.edge.total_bytes > 0 && !isDimmed && (
                      <path
                        d={item.d}
                        fill="none"
                        stroke={highlighted ? palette.pulseActive : palette.pulseDefault}
                        strokeWidth={Math.max(1.2, Math.min(2.2, item.strokeWidth * 0.52))}
                        strokeDasharray="5 11"
                        strokeLinecap="round"
                        opacity={highlighted ? 0.95 : 0.65}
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
                        opacity={isDimmed ? 0.3 : 1}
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
                          fill={highlighted ? palette.pillActiveFill : palette.pillFill}
                          stroke={highlighted ? palette.pillActiveStroke : palette.pillStroke}
                          strokeWidth={1}
                        />
                        <text
                          y={3.2}
                          textAnchor="middle"
                          fill={highlighted ? palette.pillActiveText : palette.pillText}
                          className="font-mono text-[9.5px] font-medium"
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

                const peerColors = getPeerColors(node, isDark);
                const { title, subtitle, isExternalWithoutAlias, cardWidth, cardHeight, rectY } =
                  getNodeLabelInfo(node, y, radius);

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
                        stroke={isSelected ? palette.selectionRing : palette.hoverRing}
                        strokeWidth={1.5}
                        strokeDasharray={isSelected ? undefined : "3 3"}
                        opacity={0.9}
                      />
                    )}

                    {node.role === "hub" && (
                      <>
                        <circle
                          r={radius + 5}
                          fill={palette.hubOuterFill}
                          stroke={palette.hubOuterStroke}
                          strokeWidth={1}
                        />
                        <circle
                          r={radius}
                          fill={palette.hubFill}
                          stroke={palette.hubStroke}
                          strokeWidth={2.2}
                          filter={isDark ? "url(#wgscope-emerald-glow)" : undefined}
                        />
                        <text
                          y={4}
                          textAnchor="middle"
                          fill={palette.hubText}
                          className="font-mono text-[11px] font-bold"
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
                            filter={isDark ? "url(#wgscope-emerald-glow)" : undefined}
                          />
                        )}
                        <circle
                          r={radius}
                          fill={peerColors.fill}
                          stroke={peerColors.stroke}
                          strokeWidth={2}
                        />
                        <circle r={4} fill={peerColors.dot} />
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
                          fill={node.routed_via_ip ? palette.routedHostFill : palette.extFill}
                          stroke={node.routed_via_ip ? palette.routedHostStroke : palette.extStroke}
                          strokeWidth={1.8}
                        />
                        <circle
                          r={3.5}
                          fill={node.routed_via_ip ? palette.routedHostDot : palette.extDot}
                        />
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
                        fill={palette.labelFill}
                        stroke={isSelected ? palette.labelSelectedStroke : palette.labelStroke}
                        strokeWidth={1}
                      />
                      <text
                        y={subtitle ? rectY + 11.5 : rectY + 13.5}
                        textAnchor="middle"
                        fill={palette.labelAlias}
                        className={
                          isExternalWithoutAlias
                            ? "font-mono text-[10px] font-semibold"
                            : "text-[10.5px] font-semibold"
                        }
                      >
                        {title}
                      </text>
                      {subtitle && (
                        <text
                          y={rectY + 22.5}
                          textAnchor="middle"
                          fill={palette.labelIp}
                          className={
                            isExternalWithoutAlias ? "text-[9.5px]" : "font-mono text-[9.5px]"
                          }
                        >
                          {subtitle}
                        </text>
                      )}
                    </g>
                  </g>
                );
              })}
            </g>
          </svg>

          {/* Compact Zoom / Pan Controls */}
          <div className="absolute right-3 bottom-3 z-10 flex items-center gap-1 rounded-lg border border-strong bg-surface/95 p-1 shadow-lg backdrop-blur">
            <button
              type="button"
              onClick={() => setZoom((z) => clampZoom(z - 0.2))}
              disabled={zoom <= MIN_ZOOM}
              title="Zoom out"
              aria-label="Zoom out"
              className="rounded p-1.5 text-secondary transition hover:bg-surface-hover hover:text-primary disabled:opacity-40"
            >
              <ZoomOut className="h-3.5 w-3.5" />
            </button>
            <span className="min-w-[38px] text-center font-mono text-[10px] text-secondary">
              {Math.round(zoom * 100)}%
            </span>
            <button
              type="button"
              onClick={() => setZoom((z) => clampZoom(z + 0.2))}
              disabled={zoom >= MAX_ZOOM}
              title="Zoom in"
              aria-label="Zoom in"
              className="rounded p-1.5 text-secondary transition hover:bg-surface-hover hover:text-primary disabled:opacity-40"
            >
              <ZoomIn className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={handleResetView}
              disabled={zoom === 1 && pan.x === 0 && pan.y === 0}
              title="Reset view"
              aria-label="Reset view"
              className="rounded p-1.5 text-secondary transition hover:bg-surface-hover hover:text-primary disabled:opacity-40"
            >
              <Maximize2 className="h-3.5 w-3.5" />
            </button>
          </div>

          {/* Edge Hover Tooltip */}
          {hoveredEdgeObj && tooltipPos && (
            <div
              className="pointer-events-none absolute z-20 w-64 rounded-lg border border-strong bg-surface/95 p-3 text-[11px] shadow-2xl backdrop-blur"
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
              <div className="mb-1.5 border-b border-subtle pb-1.5">
                <div className="truncate font-semibold text-primary">
                  {hoveredEdgeObj.edge.src_alias || hoveredEdgeObj.edge.src_ip} →{" "}
                  {hoveredEdgeObj.edge.dst_alias || hoveredEdgeObj.edge.dst_ip}
                </div>
                <div className="font-mono text-[10px] text-secondary">
                  {hoveredEdgeObj.edge.src_ip} → {hoveredEdgeObj.edge.dst_ip}
                </div>
              </div>

              <div className="space-y-1 font-mono">
                <div className="flex justify-between">
                  <span className="text-sky-600 dark:text-sky-400">Sent</span>
                  <span className="text-primary">
                    {formatBytes(hoveredEdgeObj.edge.bytes_sent)}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-emerald-600 dark:text-emerald-400">Recv</span>
                  <span className="text-primary">
                    {formatBytes(hoveredEdgeObj.edge.bytes_recv)}
                  </span>
                </div>
                <div className="flex justify-between border-t border-subtle pt-1">
                  <span className="text-muted">
                    Total ({hoveredEdgeObj.edge.flow_count}{" "}
                    {hoveredEdgeObj.edge.flow_count === 1 ? "flow" : "flows"})
                  </span>
                  <span className="font-semibold text-primary">
                    {formatBytes(hoveredEdgeObj.edge.total_bytes)}
                  </span>
                </div>
              </div>

              {hoveredEdgeObj.edge.protocols.length > 0 && (
                <div className="mt-2 flex flex-wrap gap-1 border-t border-subtle pt-1.5">
                  {hoveredEdgeObj.edge.protocols.map((proto) => (
                    <span
                      key={proto}
                      className="rounded border border-subtle bg-surface-subtle px-1.5 py-0.5 font-mono text-[10px] text-secondary"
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
