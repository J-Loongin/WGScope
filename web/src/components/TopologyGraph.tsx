import { Expand, Minimize2, RotateCcw, Route, Share2, ZoomIn, ZoomOut } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import type { FlowRange, FlowTopologyResponse, TopologyEdge, TopologyNode } from "../api/types.ts";
import { useTheme } from "../hooks/useTheme.tsx";
import { formatBytes } from "../utils/format.ts";

type TopologyViewMode = "path" | "direct";

interface TopologyGraphProps {
  topology: FlowTopologyResponse | null;
  range: FlowRange;
  loading: boolean;
  selectedIp: string | null;
  selectedEdgeKey: string | null;
  onSelectIp: (ip: string | null) => void;
  onSelectEdge: (edgeKey: string | null) => void;
}

interface PlacedNode {
  node: TopologyNode;
  colIndex: number;
  x: number;
  y: number;
  w: number;
  h: number;
  transitBytes: number;
}

interface ColumnHeader {
  key: string;
  label: string;
  x: number;
  y: number;
}

interface SubnetGroupFrame {
  key: string;
  cidr: string;
  peerIp: string;
  x: number;
  y: number;
  w: number;
  h: number;
}

interface IdleSubnetCard {
  key: string;
  cidr: string;
  peerIp: string;
  colIndex: number;
  x: number;
  y: number;
  w: number;
  h: number;
}

interface SkeletonLink {
  key: string;
  x1: number;
  y1: number;
  x2: number;
  y2: number;
  d: string;
  peerIp: string;
  isSubnet: boolean;
}

interface HopLink {
  key: string;
  leftIp: string;
  rightIp: string;
  x1: number;
  y1: number;
  x2: number;
  y2: number;
  d: string;
  pillX: number;
  pillY: number;
  totalBytes: number;
  leftToRightBytes: number;
  rightToLeftBytes: number;
  flowCount: number;
  strokeWidth: number;
  protocols: string[];
  logicalEdges: TopologyEdge[];
}

interface DirectConversation {
  key: string;
  leftIp: string;
  rightIp: string;
  x1: number;
  y1: number;
  x2: number;
  y2: number;
  d: string;
  pillX: number;
  pillY: number;
  totalBytes: number;
  leftToRightBytes: number;
  rightToLeftBytes: number;
  flowCount: number;
  strokeWidth: number;
  protocols: string[];
  primaryEdge: TopologyEdge;
  logicalEdges: TopologyEdge[];
}

interface ActiveTooltip {
  x: number;
  y: number;
  title: string;
  subtitle: string;
  totalBytes: number;
  flowCount: number;
  forwardLabel: string;
  forwardBytes: number;
  reverseLabel: string;
  reverseBytes: number;
  protocols: string[];
  topFlows: TopologyEdge[];
}

interface GraphPalette {
  dotGrid: string;
  glowInner: string;
  glowMid: string;
  glowOuter: string;
  colHeader: string;
  cardFill: string;
  cardStroke: string;
  cardHoverStroke: string;
  cardSelectedStroke: string;
  hubFill: string;
  hubStroke: string;
  hubBadgeFill: string;
  hubBadgeStroke: string;
  hubBadgeText: string;
  subnetFrameFill: string;
  subnetFrameStroke: string;
  subnetFrameText: string;
  idleSubnetFill: string;
  idleSubnetStroke: string;
  skeletonStroke: string;
  skeletonSubnetStroke: string;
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
  trafficActiveText: string;
  transitText: string;
  titleText: string;
  subtitleText: string;
  mutedText: string;
}

const DARK_PALETTE: GraphPalette = {
  dotGrid: "#27272a",
  glowInner: "rgba(16, 185, 129, 0.05)",
  glowMid: "rgba(6, 182, 212, 0.02)",
  glowOuter: "rgba(9, 9, 11, 0)",
  colHeader: "#71717a",
  cardFill: "rgba(24, 24, 27, 0.96)",
  cardStroke: "#27272a",
  cardHoverStroke: "#38bdf8",
  cardSelectedStroke: "#34d399",
  hubFill: "rgba(12, 30, 44, 0.96)",
  hubStroke: "#0369a1",
  hubBadgeFill: "rgba(14, 165, 233, 0.16)",
  hubBadgeStroke: "rgba(56, 189, 248, 0.45)",
  hubBadgeText: "#7dd3fc",
  subnetFrameFill: "rgba(4, 47, 46, 0.22)",
  subnetFrameStroke: "#0f766e",
  subnetFrameText: "#5eead4",
  idleSubnetFill: "rgba(24, 24, 27, 0.72)",
  idleSubnetStroke: "#0f766e",
  skeletonStroke: "#3f3f46",
  skeletonSubnetStroke: "#115e59",
  edgeDefault: "#0ea5e9",
  edgeActive: "#10b981",
  edgeDim: "#27272a",
  pulseDefault: "#7dd3fc",
  pulseActive: "#6ee7b7",
  pillFill: "#18181b",
  pillStroke: "#3f3f46",
  pillText: "#f4f4f5",
  pillActiveFill: "#062c22",
  pillActiveStroke: "#10b981",
  pillActiveText: "#6ee7b7",
  trafficActiveText: "#34d399",
  transitText: "#38bdf8",
  titleText: "#f4f4f5",
  subtitleText: "#a1a1aa",
  mutedText: "#71717a",
};

const LIGHT_PALETTE: GraphPalette = {
  dotGrid: "#cbd5e1",
  glowInner: "rgba(14, 165, 233, 0.03)",
  glowMid: "rgba(16, 185, 129, 0.015)",
  glowOuter: "rgba(248, 250, 252, 0)",
  colHeader: "#64748b",
  cardFill: "#ffffff",
  cardStroke: "#e2e8f0",
  cardHoverStroke: "#0284c7",
  cardSelectedStroke: "#059669",
  hubFill: "#f8fafc",
  hubStroke: "#bae6fd",
  hubBadgeFill: "#e0f2fe",
  hubBadgeStroke: "#7dd3fc",
  hubBadgeText: "#0369a1",
  subnetFrameFill: "rgba(240, 253, 250, 0.55)",
  subnetFrameStroke: "#5eead4",
  subnetFrameText: "#0f766e",
  idleSubnetFill: "rgba(255, 255, 255, 0.85)",
  idleSubnetStroke: "#99f6e4",
  skeletonStroke: "#cbd5e1",
  skeletonSubnetStroke: "#99f6e4",
  edgeDefault: "#0284c7",
  edgeActive: "#059669",
  edgeDim: "#cbd5e1",
  pulseDefault: "#38bdf8",
  pulseActive: "#34d399",
  pillFill: "#ffffff",
  pillStroke: "#cbd5e1",
  pillText: "#0f172a",
  pillActiveFill: "#ecfdf5",
  pillActiveStroke: "#059669",
  pillActiveText: "#065f46",
  trafficActiveText: "#059669",
  transitText: "#0284c7",
  titleText: "#0f172a",
  subtitleText: "#64748b",
  mutedText: "#94a3b8",
};

const NODE_W = 216;
const NODE_H = 60;
const HUB_W = 216;
const HUB_H = 64;
const ROW_GAP = 14;
const BLOCK_GAP = 26;
const MIN_ZOOM = 0.6;
const MAX_ZOOM = 2.0;

function ipv4ToNum(ip: string): number {
  const parts = ip.split(".");
  if (parts.length !== 4) return Number.MAX_SAFE_INTEGER;
  let acc = 0;
  for (const part of parts) {
    const n = Number.parseInt(part, 10);
    if (!Number.isInteger(n) || n < 0 || n > 255) {
      return Number.MAX_SAFE_INTEGER;
    }
    acc = acc * 256 + n;
  }
  return acc;
}

function compareNodesByIp(a: TopologyNode, b: TopologyNode): number {
  const diff = ipv4ToNum(a.ip) - ipv4ToNum(b.ip);
  if (diff !== 0) return diff;
  return a.ip.localeCompare(b.ip);
}

function truncateLabel(text: string, maxLen: number): string {
  if (text.length <= maxLen) return text;
  return `${text.slice(0, maxLen - 1)}…`;
}

function getNodeVisualMeta(
  node: TopologyNode,
  isDark: boolean,
): {
  accent: string;
  roleLabel: string;
} {
  if (node.role === "hub") {
    return {
      accent: isDark ? "#38bdf8" : "#0284c7",
      roleLabel: "Hub",
    };
  }
  if (node.role === "external") {
    if (node.is_broadcast) {
      return {
        accent: isDark ? "#71717a" : "#94a3b8",
        roleLabel: "Broadcast",
      };
    }
    if (node.routed_via_ip) {
      return {
        accent: isDark ? "#2dd4bf" : "#0d9488",
        roleLabel: "Routed LAN",
      };
    }
    return {
      accent: isDark ? "#818cf8" : "#6366f1",
      roleLabel: "External",
    };
  }
  if (!node.enabled) {
    return {
      accent: isDark ? "#fbbf24" : "#d97706",
      roleLabel: "Disabled",
    };
  }
  if (node.online) {
    return {
      accent: isDark ? "#34d399" : "#10b981",
      roleLabel: "Online",
    };
  }
  return {
    accent: isDark ? "#52525b" : "#94a3b8",
    roleLabel: "Offline",
  };
}

function bezierPointAt(
  x1: number,
  y1: number,
  cx1: number,
  cy1: number,
  cx2: number,
  cy2: number,
  x2: number,
  y2: number,
  t: number,
): { x: number; y: number } {
  const mt = 1 - t;
  const mt2 = mt * mt;
  const t2 = t * t;
  const x = mt2 * mt * x1 + 3 * mt2 * t * cx1 + 3 * mt * t2 * cx2 + t2 * t * x2;
  const y = mt2 * mt * y1 + 3 * mt2 * t * cy1 + 3 * mt * t2 * cy2 + t2 * t * y2;
  return { x, y };
}

function buildHorizontalBezier(
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  pillT = 0.5,
): { d: string; pillX: number; pillY: number } {
  const span = Math.abs(x2 - x1);
  const sign = x2 >= x1 ? 1 : -1;
  const handle = Math.max(30, span * 0.45);
  const cx1 = x1 + sign * handle;
  const cy1 = y1;
  const cx2 = x2 - sign * handle;
  const cy2 = y2;
  const pt = bezierPointAt(x1, y1, cx1, cy1, cx2, cy2, x2, y2, pillT);
  return {
    d: `M ${x1.toFixed(1)} ${y1.toFixed(1)} C ${cx1.toFixed(1)} ${cy1.toFixed(1)} ${cx2.toFixed(1)} ${cy2.toFixed(1)} ${x2.toFixed(1)} ${y2.toFixed(1)}`,
    pillX: pt.x,
    pillY: pt.y,
  };
}

function buildDirectConversationPath(
  left: PlacedNode,
  right: PlacedNode,
  arcSlot: number,
): { x1: number; y1: number; x2: number; y2: number; d: string; pillX: number; pillY: number } {
  if (left.colIndex === right.colIndex) {
    const dir = left.colIndex <= 1 ? -1 : 1;
    const x1 = left.x + dir * (left.w / 2);
    const y1 = left.y;
    const x2 = right.x + dir * (right.w / 2);
    const y2 = right.y;
    const bow = Math.max(54, Math.abs(y2 - y1) * 0.38) + arcSlot * 18;
    const cx = x1 + dir * bow;
    const cy = (y1 + y2) / 2;
    const pillX = 0.25 * x1 + 0.5 * cx + 0.25 * x2;
    const pillY = 0.25 * y1 + 0.5 * cy + 0.25 * y2;
    return {
      x1,
      y1,
      x2,
      y2,
      d: `M ${x1.toFixed(1)} ${y1.toFixed(1)} Q ${cx.toFixed(1)} ${cy.toFixed(1)} ${x2.toFixed(1)} ${y2.toFixed(1)}`,
      pillX,
      pillY,
    };
  }

  const x1 = left.x + left.w / 2;
  const y1 = left.y;
  const x2 = right.x - right.w / 2;
  const y2 = right.y;
  const colSpan = right.colIndex - left.colIndex;

  if (colSpan === 1) {
    const pillT = right.node.role === "hub" ? 0.36 : left.node.role === "hub" ? 0.64 : 0.5;
    const { d, pillX, pillY } = buildHorizontalBezier(x1, y1, x2, y2, pillT);
    return { x1, y1, x2, y2, d, pillX, pillY };
  }

  // Span >= 2 columns: bow cleanly over or under intermediate columns so it avoids crossing cards
  const dir = arcSlot % 2 === 0 ? -1 : 1;
  const tier = Math.floor(arcSlot / 2);
  const bowOffset = (88 + colSpan * 24 + tier * 36) * dir;
  const cx = (x1 + x2) / 2;
  const cy = (y1 + y2) / 2 + bowOffset;
  const pillX = 0.25 * x1 + 0.5 * cx + 0.25 * x2;
  const pillY = 0.25 * y1 + 0.5 * cy + 0.25 * y2;
  return {
    x1,
    y1,
    x2,
    y2,
    d: `M ${x1.toFixed(1)} ${y1.toFixed(1)} Q ${cx.toFixed(1)} ${cy.toFixed(1)} ${x2.toFixed(1)} ${y2.toFixed(1)}`,
    pillX,
    pillY,
  };
}

function centerColumnVertically(
  items: { y: number; h: number }[],
  frames: SubnetGroupFrame[] = [],
  targetCenterY = 0,
) {
  if (items.length === 0) return;
  let minY = Infinity;
  let maxY = -Infinity;
  for (const item of items) {
    minY = Math.min(minY, item.y - item.h / 2);
    maxY = Math.max(maxY, item.y + item.h / 2);
  }
  const dy = targetCenterY - (minY + maxY) / 2;
  for (const item of items) {
    item.y += dy;
  }
  for (const f of frames) {
    f.y += dy;
  }
}

function computeLayeredLayout(
  nodes: TopologyNode[],
  containerW: number,
): {
  placedMap: Map<string, PlacedNode>;
  columnHeaders: ColumnHeader[];
  subnetFrames: SubnetGroupFrame[];
  idleSubnets: IdleSubnetCard[];
  skeletonLinks: SkeletonLink[];
  hasRoutedLan: boolean;
} {
  const placedMap = new Map<string, PlacedNode>();
  const columnHeaders: ColumnHeader[] = [];
  const subnetFrames: SubnetGroupFrame[] = [];
  const idleSubnets: IdleSubnetCard[] = [];
  const skeletonLinks: SkeletonLink[] = [];

  if (nodes.length === 0) {
    return {
      placedMap,
      columnHeaders,
      subnetFrames,
      idleSubnets,
      skeletonLinks,
      hasRoutedLan: false,
    };
  }

  const sorted = [...nodes].sort(compareNodesByIp);
  const hubs = sorted.filter((n) => n.role === "hub");
  const peers = sorted.filter((n) => n.role === "peer");
  const peerIpSet = new Set(peers.map((p) => p.ip));
  const externals = sorted.filter((n) => n.role === "external");

  const routedExternals = externals.filter(
    (n) => n.routed_via_ip && peerIpSet.has(n.routed_via_ip),
  );
  const routedGwSet = new Set(routedExternals.map((n) => n.routed_via_ip!));
  const directExternals = externals.filter(
    (n) => !n.routed_via_ip || !peerIpSet.has(n.routed_via_ip),
  );

  const gatewayPeers = peers.filter(
    (p) => (p.enabled && p.routed_subnets.length > 0) || routedGwSet.has(p.ip),
  );
  const gatewayIpSet = new Set(gatewayPeers.map((g) => g.ip));
  const clientPeers = peers.filter((p) => !gatewayIpSet.has(p.ip));

  const totalColsEstimate =
    gatewayPeers.length > 0
      ? (clientPeers.length > 0 ? 1 : 0) + (hubs.length > 0 ? 1 : 0) + 2
      : directExternals.length > 0
        ? (clientPeers.length > 0 ? 1 : 0) + (hubs.length > 0 ? 1 : 0) + 1
        : clientPeers.length >= 2
          ? hubs.length > 0
            ? 3
            : 2
          : (clientPeers.length > 0 ? 1 : 0) + (hubs.length > 0 ? 1 : 0);

  const usableW = Math.max(320, containerW - 64);
  const colGap =
    totalColsEstimate > 1
      ? Math.max(
          52,
          Math.min(
            108,
            Math.floor((usableW - totalColsEstimate * NODE_W) / (totalColsEstimate - 1)),
          ),
        )
      : 80;
  const colStride = NODE_W + colGap;
  const colCenterX = (colIdx: number, totalCols: number) =>
    (colIdx - (totalCols - 1) / 2) * colStride;

  const placeSimpleColumn = (colNodes: TopologyNode[], colIndex: number, x: number) => {
    const totalH =
      colNodes.length * (colNodes[0]?.role === "hub" ? HUB_H : NODE_H) +
      Math.max(0, colNodes.length - 1) * ROW_GAP;
    let curY = -totalH / 2;
    const items: PlacedNode[] = [];
    for (const node of colNodes) {
      const isHub = node.role === "hub";
      const w = isHub ? HUB_W : NODE_W;
      const h = isHub ? HUB_H : NODE_H;
      const placed: PlacedNode = {
        node,
        colIndex,
        x,
        y: curY + h / 2,
        w,
        h,
        transitBytes: 0,
      };
      curY += h + ROW_GAP;
      placedMap.set(node.ip, placed);
      items.push(placed);
    }
    return items;
  };

  if (gatewayPeers.length > 0) {
    const hasClients = clientPeers.length > 0;
    const hasHubs = hubs.length > 0;
    const totalCols = (hasClients ? 1 : 0) + (hasHubs ? 1 : 0) + 2;

    let colCursor = 0;
    const clientColIdx = hasClients ? colCursor++ : -1;
    const hubColIdx = hasHubs ? colCursor++ : -1;
    const gwColIdx = colCursor++;
    const targetColIdx = colCursor;

    const gwX = colCenterX(gwColIdx, totalCols);
    const targetX = colCenterX(targetColIdx, totalCols);

    const targetItemsForCentering: { y: number; h: number }[] = [];
    const framesForCentering: SubnetGroupFrame[] = [];

    let cursorY = 0;

    gatewayPeers.forEach((gw, gwIdx) => {
      if (gwIdx > 0) {
        cursorY += BLOCK_GAP;
      }

      const gwHosts = routedExternals.filter((h) => h.routed_via_ip === gw.ip);
      const hostsBySubnet = new Map<string, TopologyNode[]>();
      const orphanHosts: TopologyNode[] = [];
      const activeSubnets = gw.enabled ? gw.routed_subnets : [];

      for (const host of gwHosts) {
        if (host.routed_via_subnet && activeSubnets.includes(host.routed_via_subnet)) {
          const list = hostsBySubnet.get(host.routed_via_subnet) ?? [];
          list.push(host);
          hostsBySubnet.set(host.routed_via_subnet, list);
        } else {
          orphanHosts.push(host);
        }
      }

      const gwStartY = cursorY;
      let subBlockIdx = 0;

      for (const cidr of activeSubnets) {
        const hosts = hostsBySubnet.get(cidr) ?? [];
        const isSingleHostSlash32 = hosts.length === 1 && cidr === `${hosts[0]!.ip}/32`;

        if (subBlockIdx > 0) {
          cursorY += ROW_GAP;
        }
        subBlockIdx += 1;

        if (isSingleHostSlash32) {
          const host = hosts[0]!;
          const placed: PlacedNode = {
            node: host,
            colIndex: targetColIdx,
            x: targetX,
            y: cursorY + NODE_H / 2,
            w: NODE_W,
            h: NODE_H,
            transitBytes: 0,
          };
          placedMap.set(host.ip, placed);
          targetItemsForCentering.push(placed);
          cursorY += NODE_H;
        } else if (hosts.length === 0) {
          const idle: IdleSubnetCard = {
            key: `idle::${gw.ip}::${cidr}`,
            cidr,
            peerIp: gw.ip,
            colIndex: targetColIdx,
            x: targetX,
            y: cursorY + NODE_H / 2,
            w: NODE_W,
            h: NODE_H,
          };
          idleSubnets.push(idle);
          targetItemsForCentering.push(idle);
          cursorY += NODE_H;
        } else {
          const frameTop = cursorY;
          const headerPad = 24;
          const bottomPad = 10;
          let hostY = frameTop + headerPad;
          for (const host of hosts) {
            const placed: PlacedNode = {
              node: host,
              colIndex: targetColIdx,
              x: targetX,
              y: hostY + NODE_H / 2,
              w: NODE_W,
              h: NODE_H,
              transitBytes: 0,
            };
            placedMap.set(host.ip, placed);
            targetItemsForCentering.push(placed);
            hostY += NODE_H + ROW_GAP;
          }
          const frameBottom = hostY - ROW_GAP + bottomPad;
          const frame: SubnetGroupFrame = {
            key: `frame::${gw.ip}::${cidr}`,
            cidr,
            peerIp: gw.ip,
            x: targetX - NODE_W / 2 - 10,
            y: frameTop,
            w: NODE_W + 20,
            h: frameBottom - frameTop,
          };
          subnetFrames.push(frame);
          framesForCentering.push(frame);
          cursorY = frameBottom;
        }
      }

      for (const host of orphanHosts) {
        if (subBlockIdx > 0) {
          cursorY += ROW_GAP;
        }
        subBlockIdx += 1;
        const placed: PlacedNode = {
          node: host,
          colIndex: targetColIdx,
          x: targetX,
          y: cursorY + NODE_H / 2,
          w: NODE_W,
          h: NODE_H,
          transitBytes: 0,
        };
        placedMap.set(host.ip, placed);
        targetItemsForCentering.push(placed);
        cursorY += NODE_H;
      }

      if (subBlockIdx === 0) {
        cursorY += NODE_H;
      }

      const gwMidY = (gwStartY + cursorY) / 2;
      const gwPlaced: PlacedNode = {
        node: gw,
        colIndex: gwColIdx,
        x: gwX,
        y: gwMidY,
        w: NODE_W,
        h: NODE_H,
        transitBytes: 0,
      };
      placedMap.set(gw.ip, gwPlaced);
      targetItemsForCentering.push(gwPlaced);
    });

    if (directExternals.length > 0) {
      cursorY += BLOCK_GAP;
      directExternals.forEach((ext, idx) => {
        if (idx > 0) {
          cursorY += ROW_GAP;
        }
        const placed: PlacedNode = {
          node: ext,
          colIndex: targetColIdx,
          x: targetX,
          y: cursorY + NODE_H / 2,
          w: NODE_W,
          h: NODE_H,
          transitBytes: 0,
        };
        placedMap.set(ext.ip, placed);
        targetItemsForCentering.push(placed);
        cursorY += NODE_H;
      });
    }

    centerColumnVertically(targetItemsForCentering, framesForCentering, 0);

    if (hasClients) {
      placeSimpleColumn(clientPeers, clientColIdx, colCenterX(clientColIdx, totalCols));
    }
    if (hasHubs) {
      placeSimpleColumn(hubs, hubColIdx, colCenterX(hubColIdx, totalCols));
    }

    let minTopY = Infinity;
    for (const p of placedMap.values()) {
      minTopY = Math.min(minTopY, p.y - p.h / 2);
    }
    for (const f of subnetFrames) {
      minTopY = Math.min(minTopY, f.y);
    }
    for (const idle of idleSubnets) {
      minTopY = Math.min(minTopY, idle.y - idle.h / 2);
    }
    const headerY = minTopY - 20;

    if (hasClients) {
      columnHeaders.push({
        key: "clients",
        label: "CLIENTS",
        x: colCenterX(clientColIdx, totalCols),
        y: headerY,
      });
    }
    if (hasHubs) {
      columnHeaders.push({
        key: "hub",
        label: "WG0 HUB",
        x: colCenterX(hubColIdx, totalCols),
        y: headerY,
      });
    }
    columnHeaders.push({
      key: "gateways",
      label: "SUBNET GATEWAYS",
      x: gwX,
      y: headerY,
    });
    columnHeaders.push({
      key: "targets",
      label: "ROUTED LAN / TARGETS",
      x: targetX,
      y: headerY,
    });
  } else if (directExternals.length > 0) {
    const hasPeers = clientPeers.length > 0;
    const hasHubs = hubs.length > 0;
    const totalCols = (hasPeers ? 1 : 0) + (hasHubs ? 1 : 0) + 1;
    let colCursor = 0;
    const peerColIdx = hasPeers ? colCursor++ : -1;
    const hubColIdx = hasHubs ? colCursor++ : -1;
    const extColIdx = colCursor;

    if (hasPeers) {
      placeSimpleColumn(clientPeers, peerColIdx, colCenterX(peerColIdx, totalCols));
    }
    if (hasHubs) {
      placeSimpleColumn(hubs, hubColIdx, colCenterX(hubColIdx, totalCols));
    }
    placeSimpleColumn(directExternals, extColIdx, colCenterX(extColIdx, totalCols));

    let minTopY = Infinity;
    for (const p of placedMap.values()) {
      minTopY = Math.min(minTopY, p.y - p.h / 2);
    }
    const headerY = minTopY - 20;

    if (hasPeers) {
      columnHeaders.push({
        key: "peers",
        label: "PEERS",
        x: colCenterX(peerColIdx, totalCols),
        y: headerY,
      });
    }
    if (hasHubs) {
      columnHeaders.push({
        key: "hub",
        label: "WG0 HUB",
        x: colCenterX(hubColIdx, totalCols),
        y: headerY,
      });
    }
    columnHeaders.push({
      key: "externals",
      label: "EXTERNAL / TARGETS",
      x: colCenterX(extColIdx, totalCols),
      y: headerY,
    });
  } else if (clientPeers.length >= 2) {
    const split = Math.ceil(clientPeers.length / 2);
    const leftPeers = clientPeers.slice(0, split);
    const rightPeers = clientPeers.slice(split);
    const hasHubs = hubs.length > 0;
    const totalCols = hasHubs ? 3 : 2;
    const leftCol = 0;
    const hubCol = hasHubs ? 1 : -1;
    const rightCol = hasHubs ? 2 : 1;

    placeSimpleColumn(leftPeers, leftCol, colCenterX(leftCol, totalCols));
    if (hasHubs) {
      placeSimpleColumn(hubs, hubCol, colCenterX(hubCol, totalCols));
    }
    placeSimpleColumn(rightPeers, rightCol, colCenterX(rightCol, totalCols));

    let minTopY = Infinity;
    for (const p of placedMap.values()) {
      minTopY = Math.min(minTopY, p.y - p.h / 2);
    }
    const headerY = minTopY - 20;

    columnHeaders.push({
      key: "peers-left",
      label: "PEERS",
      x: colCenterX(leftCol, totalCols),
      y: headerY,
    });
    if (hasHubs) {
      columnHeaders.push({
        key: "hub",
        label: "WG0 HUB",
        x: colCenterX(hubCol, totalCols),
        y: headerY,
      });
    }
    columnHeaders.push({
      key: "peers-right",
      label: "PEERS",
      x: colCenterX(rightCol, totalCols),
      y: headerY,
    });
  } else {
    const hasPeers = clientPeers.length > 0;
    const hasHubs = hubs.length > 0;
    const totalCols = (hasPeers ? 1 : 0) + (hasHubs ? 1 : 0);
    let colCursor = 0;
    const peerCol = hasPeers ? colCursor++ : -1;
    const hubCol = hasHubs ? colCursor : -1;

    if (hasPeers) {
      placeSimpleColumn(clientPeers, peerCol, colCenterX(peerCol, totalCols));
    }
    if (hasHubs) {
      placeSimpleColumn(hubs, hubCol, colCenterX(hubCol, totalCols));
    }

    let minTopY = Infinity;
    for (const p of placedMap.values()) {
      minTopY = Math.min(minTopY, p.y - p.h / 2);
    }
    const headerY = minTopY - 20;

    if (hasPeers) {
      columnHeaders.push({
        key: "peers",
        label: "PEERS",
        x: colCenterX(peerCol, totalCols),
        y: headerY,
      });
    }
    if (hasHubs) {
      columnHeaders.push({
        key: "hub",
        label: "WG0 HUB",
        x: colCenterX(hubCol, totalCols),
        y: headerY,
      });
    }
  }

  // Structural WireGuard skeleton links
  const primaryHub = hubs[0] ? (placedMap.get(hubs[0].ip) ?? null) : null;
  if (primaryHub) {
    for (const peer of peers) {
      const placedPeer = placedMap.get(peer.ip);
      if (!placedPeer || placedPeer.colIndex === primaryHub.colIndex) continue;
      const left = placedPeer.colIndex < primaryHub.colIndex ? placedPeer : primaryHub;
      const right = placedPeer.colIndex < primaryHub.colIndex ? primaryHub : placedPeer;
      const x1 = left.x + left.w / 2;
      const y1 = left.y;
      const x2 = right.x - right.w / 2;
      const y2 = right.y;
      const { d } = buildHorizontalBezier(x1, y1, x2, y2, 0.5);
      skeletonLinks.push({
        key: `${left.node.ip}::${right.node.ip}`,
        x1,
        y1,
        x2,
        y2,
        d,
        peerIp: peer.ip,
        isSubnet: false,
      });
    }
  }

  for (const host of routedExternals) {
    const gw = host.routed_via_ip ? placedMap.get(host.routed_via_ip) : undefined;
    const placedHost = placedMap.get(host.ip);
    if (!gw || !placedHost) continue;
    const x1 = gw.x + gw.w / 2;
    const y1 = gw.y;
    const x2 = placedHost.x - placedHost.w / 2;
    const y2 = placedHost.y;
    const { d } = buildHorizontalBezier(x1, y1, x2, y2, 0.5);
    skeletonLinks.push({
      key: `${gw.node.ip}::${placedHost.node.ip}`,
      x1,
      y1,
      x2,
      y2,
      d,
      peerIp: gw.node.ip,
      isSubnet: true,
    });
  }

  for (const idle of idleSubnets) {
    const gw = placedMap.get(idle.peerIp);
    if (!gw) continue;
    const x1 = gw.x + gw.w / 2;
    const y1 = gw.y;
    const x2 = idle.x - idle.w / 2;
    const y2 = idle.y;
    const { d } = buildHorizontalBezier(x1, y1, x2, y2, 0.5);
    skeletonLinks.push({
      key: idle.key,
      x1,
      y1,
      x2,
      y2,
      d,
      peerIp: idle.peerIp,
      isSubnet: true,
    });
  }

  return {
    placedMap,
    columnHeaders,
    subnetFrames,
    idleSubnets,
    skeletonLinks,
    hasRoutedLan: routedExternals.length > 0 || idleSubnets.length > 0,
  };
}

function buildPhysicalHopChain(
  edge: TopologyEdge,
  hubIp: string | null,
  placedMap: Map<string, PlacedNode>,
): string[] {
  const srcVia = placedMap.get(edge.src_ip)?.node.routed_via_ip ?? null;
  const dstVia = placedMap.get(edge.dst_ip)?.node.routed_via_ip ?? null;

  const chain: string[] = [edge.src_ip];
  if (srcVia && srcVia !== edge.src_ip && placedMap.has(srcVia)) {
    chain.push(srcVia);
  }

  if (hubIp && placedMap.has(hubIp)) {
    const last = chain[chain.length - 1];
    const sameGatewayLan = Boolean(srcVia && dstVia && srcVia === dstVia);
    if (last !== hubIp && edge.dst_ip !== hubIp && !sameGatewayLan) {
      chain.push(hubIp);
    }
  }

  if (
    dstVia &&
    dstVia !== edge.dst_ip &&
    chain[chain.length - 1] !== dstVia &&
    placedMap.has(dstVia)
  ) {
    chain.push(dstVia);
  }

  if (chain[chain.length - 1] !== edge.dst_ip) {
    chain.push(edge.dst_ip);
  }

  return chain;
}

function normalizePair(
  a: PlacedNode,
  b: PlacedNode,
): { left: PlacedNode; right: PlacedNode; isForwardLeftToRight: boolean } {
  const swap =
    a.colIndex > b.colIndex ||
    (a.colIndex === b.colIndex &&
      (a.y > b.y || (a.y === b.y && a.node.ip.localeCompare(b.node.ip) > 0)));
  if (swap) {
    return { left: b, right: a, isForwardLeftToRight: false };
  }
  return { left: a, right: b, isForwardLeftToRight: true };
}

function getCardLabel(node: TopologyNode): {
  title: string;
  subtitle: string;
  titleMono: boolean;
} {
  if (node.role === "external") {
    const hasDistinctAlias = Boolean(node.alias && node.alias !== node.ip);
    const viaName = node.routed_via_alias || node.routed_via_ip;
    const isSingleHostSlash32 =
      Boolean(node.routed_via_subnet) && node.routed_via_subnet === `${node.ip}/32`;

    if (node.is_broadcast) {
      return {
        title: hasDistinctAlias ? truncateLabel(node.alias, 12) : node.ip,
        subtitle: hasDistinctAlias ? node.ip : "Subnet broadcast",
        titleMono: !hasDistinctAlias,
      };
    }

    if (viaName) {
      const suffix = isSingleHostSlash32 ? " · /32" : "";
      return {
        title: hasDistinctAlias ? truncateLabel(node.alias, 12) : node.ip,
        subtitle: hasDistinctAlias ? node.ip : `via ${truncateLabel(viaName, 11)}${suffix}`,
        titleMono: !hasDistinctAlias,
      };
    }

    return {
      title: hasDistinctAlias ? truncateLabel(node.alias, 12) : node.ip,
      subtitle: hasDistinctAlias ? node.ip : "External host",
      titleMono: !hasDistinctAlias,
    };
  }

  return {
    title: truncateLabel(node.alias || node.ip, 12),
    subtitle: node.ip,
    titleMono: false,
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

  const [viewMode, setViewMode] = useState<TopologyViewMode>("path");
  const [isExpanded, setIsExpanded] = useState(false);
  const [hoveredLinkKey, setHoveredLinkKey] = useState<string | null>(null);
  const [hoveredNodeIp, setHoveredNodeIp] = useState<string | null>(null);
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [dragging, setDragging] = useState(false);
  const [containerSize, setContainerSize] = useState({ width: 1120, height: 460 });

  const dragStartRef = useRef<{
    clientX: number;
    clientY: number;
    origX: number;
    origY: number;
  } | null>(null);
  const didDragRef = useRef(false);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const canvasWrapRef = useRef<HTMLDivElement | null>(null);

  const nodes = topology?.nodes ?? [];
  const edges = topology?.edges ?? [];

  useEffect(() => {
    if (!isExpanded) return undefined;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setIsExpanded(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [isExpanded]);

  useEffect(() => {
    const el = canvasWrapRef.current;
    if (!el) return undefined;
    const update = () => {
      const rect = el.getBoundingClientRect();
      if (rect.width > 0) {
        setContainerSize({
          width: Math.round(rect.width),
          height: Math.round(rect.height),
        });
      }
    };
    update();
    const observer = new ResizeObserver(() => update());
    observer.observe(el);
    return () => observer.disconnect();
  }, [isExpanded, loading, nodes.length]);

  const { placedMap, columnHeaders, subnetFrames, idleSubnets, skeletonLinks, hasRoutedLan } =
    useMemo(() => computeLayeredLayout(nodes, containerSize.width), [containerSize.width, nodes]);

  // Attribute transit bytes to gateway peers and wg0 hub for accurate card badges
  const transitMap = useMemo(() => {
    const map = new Map<string, number>();
    const addTransit = (ip: string | null | undefined, edge: TopologyEdge) => {
      if (!ip || ip === edge.src_ip || ip === edge.dst_ip) return;
      map.set(ip, (map.get(ip) ?? 0) + edge.total_bytes);
    };
    const hubIp = nodes.find((n) => n.role === "hub")?.ip ?? null;
    for (const edge of edges) {
      const srcVia = placedMap.get(edge.src_ip)?.node.routed_via_ip ?? null;
      const dstVia = placedMap.get(edge.dst_ip)?.node.routed_via_ip ?? null;
      addTransit(srcVia, edge);
      if (dstVia !== srcVia) {
        addTransit(dstVia, edge);
      }
      if (hubIp && edge.src_ip !== hubIp && edge.dst_ip !== hubIp) {
        if (!(srcVia && srcVia === dstVia)) {
          addTransit(hubIp, edge);
        }
      }
    }
    return map;
  }, [edges, nodes, placedMap]);

  const placedList = useMemo(
    () =>
      Array.from(placedMap.values()).map((item) => ({
        ...item,
        transitBytes: transitMap.get(item.node.ip) ?? 0,
      })),
    [placedMap, transitMap],
  );

  const hasBroadcastVisible = useMemo(
    () => nodes.some((n) => n.role === "external" && n.is_broadcast),
    [nodes],
  );

  const hopLinks = useMemo<HopLink[]>(() => {
    if (edges.length === 0) return [];
    const hubIp = nodes.find((n) => n.role === "hub")?.ip ?? null;

    interface HopAcc {
      left: PlacedNode;
      right: PlacedNode;
      totalBytes: number;
      leftToRightBytes: number;
      rightToLeftBytes: number;
      flowCount: number;
      protoBytes: Map<string, number>;
      logicalEdges: TopologyEdge[];
    }

    const accMap = new Map<string, HopAcc>();

    for (const edge of edges) {
      const chain = buildPhysicalHopChain(edge, hubIp, placedMap);
      for (let i = 0; i < chain.length - 1; i += 1) {
        const aIp = chain[i]!;
        const bIp = chain[i + 1]!;
        if (aIp === bIp) continue;
        const a = placedMap.get(aIp);
        const b = placedMap.get(bIp);
        if (!a || !b) continue;

        const { left, right, isForwardLeftToRight } = normalizePair(a, b);
        const key = `${left.node.ip}::${right.node.ip}`;
        const acc = accMap.get(key) ?? {
          left,
          right,
          totalBytes: 0,
          leftToRightBytes: 0,
          rightToLeftBytes: 0,
          flowCount: 0,
          protoBytes: new Map<string, number>(),
          logicalEdges: [],
        };

        acc.totalBytes += edge.total_bytes;
        if (isForwardLeftToRight) {
          acc.leftToRightBytes += edge.total_bytes;
        } else {
          acc.rightToLeftBytes += edge.total_bytes;
        }
        acc.flowCount += edge.flow_count;
        for (const proto of edge.protocols) {
          acc.protoBytes.set(proto, (acc.protoBytes.get(proto) ?? 0) + edge.total_bytes);
        }
        acc.logicalEdges.push(edge);
        accMap.set(key, acc);
      }
    }

    const accList = Array.from(accMap.values());
    const maxLog = accList.reduce(
      (max, item) => Math.max(max, Math.log10(Math.max(1, item.totalBytes) + 1)),
      1,
    );

    return accList.map((acc) => {
      const { x1, y1, x2, y2, d, pillX, pillY } = buildDirectConversationPath(
        acc.left,
        acc.right,
        0,
      );
      const edgeLog = Math.log10(Math.max(1, acc.totalBytes) + 1);
      const strokeWidth = 1.8 + (edgeLog / maxLog) * 2.6;
      const protocols = Array.from(acc.protoBytes.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, 6)
        .map(([p]) => p);
      const logicalEdges = [...acc.logicalEdges].sort((a, b) => b.total_bytes - a.total_bytes);
      return {
        key: `${acc.left.node.ip}::${acc.right.node.ip}`,
        leftIp: acc.left.node.ip,
        rightIp: acc.right.node.ip,
        x1,
        y1,
        x2,
        y2,
        d,
        pillX,
        pillY,
        totalBytes: acc.totalBytes,
        leftToRightBytes: acc.leftToRightBytes,
        rightToLeftBytes: acc.rightToLeftBytes,
        flowCount: acc.flowCount,
        strokeWidth,
        protocols,
        logicalEdges,
      };
    });
  }, [edges, nodes, placedMap]);

  const directConversations = useMemo<DirectConversation[]>(() => {
    if (edges.length === 0) return [];

    interface ConvAcc {
      left: PlacedNode;
      right: PlacedNode;
      totalBytes: number;
      leftToRightBytes: number;
      rightToLeftBytes: number;
      flowCount: number;
      protoBytes: Map<string, number>;
      primaryEdge: TopologyEdge;
      logicalEdges: TopologyEdge[];
    }

    const accMap = new Map<string, ConvAcc>();

    for (const edge of edges) {
      if (edge.src_ip === edge.dst_ip) continue;
      const a = placedMap.get(edge.src_ip);
      const b = placedMap.get(edge.dst_ip);
      if (!a || !b) continue;

      const { left, right, isForwardLeftToRight } = normalizePair(a, b);
      const key = `${left.node.ip}::${right.node.ip}`;
      const existing = accMap.get(key);
      if (!existing) {
        const protoBytes = new Map<string, number>();
        for (const p of edge.protocols) {
          protoBytes.set(p, edge.total_bytes);
        }
        accMap.set(key, {
          left,
          right,
          totalBytes: edge.total_bytes,
          leftToRightBytes: isForwardLeftToRight ? edge.total_bytes : 0,
          rightToLeftBytes: isForwardLeftToRight ? 0 : edge.total_bytes,
          flowCount: edge.flow_count,
          protoBytes,
          primaryEdge: edge,
          logicalEdges: [edge],
        });
      } else {
        existing.totalBytes += edge.total_bytes;
        if (isForwardLeftToRight) {
          existing.leftToRightBytes += edge.total_bytes;
        } else {
          existing.rightToLeftBytes += edge.total_bytes;
        }
        existing.flowCount += edge.flow_count;
        for (const p of edge.protocols) {
          existing.protoBytes.set(p, (existing.protoBytes.get(p) ?? 0) + edge.total_bytes);
        }
        if (edge.total_bytes > existing.primaryEdge.total_bytes) {
          existing.primaryEdge = edge;
        }
        existing.logicalEdges.push(edge);
      }
    }

    const accList = Array.from(accMap.values());
    const maxLog = accList.reduce(
      (max, item) => Math.max(max, Math.log10(Math.max(1, item.totalBytes) + 1)),
      1,
    );

    let crossColumnSlot = 0;
    return accList.map((acc) => {
      const colSpan = Math.abs(acc.right.colIndex - acc.left.colIndex);
      const slot = colSpan > 1 || colSpan === 0 ? crossColumnSlot++ : 0;
      const { x1, y1, x2, y2, d, pillX, pillY } = buildDirectConversationPath(
        acc.left,
        acc.right,
        slot,
      );
      const edgeLog = Math.log10(Math.max(1, acc.totalBytes) + 1);
      const strokeWidth = 1.8 + (edgeLog / maxLog) * 2.6;
      const protocols = Array.from(acc.protoBytes.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, 6)
        .map(([p]) => p);
      return {
        key: `${acc.left.node.ip}::${acc.right.node.ip}`,
        leftIp: acc.left.node.ip,
        rightIp: acc.right.node.ip,
        x1,
        y1,
        x2,
        y2,
        d,
        pillX,
        pillY,
        totalBytes: acc.totalBytes,
        leftToRightBytes: acc.leftToRightBytes,
        rightToLeftBytes: acc.rightToLeftBytes,
        flowCount: acc.flowCount,
        strokeWidth,
        protocols,
        primaryEdge: acc.primaryEdge,
        logicalEdges: [...acc.logicalEdges].sort((a, b) => b.total_bytes - a.total_bytes),
      };
    });
  }, [edges, placedMap]);

  const activeHopKeys = useMemo(() => new Set(hopLinks.map((h) => h.key)), [hopLinks]);
  const activeDirectKeys = useMemo(
    () => new Set(directConversations.map((c) => c.key)),
    [directConversations],
  );

  const svgWidth = Math.max(360, containerSize.width);

  const fitTransform = useMemo(() => {
    if (placedList.length === 0) {
      return {
        baseScale: 1,
        worldCenterX: 0,
        worldCenterY: 0,
        svgHeight: isExpanded ? Math.max(420, containerSize.height) : 380,
      };
    }

    let minX = Infinity;
    let maxX = -Infinity;
    let minY = Infinity;
    let maxY = -Infinity;

    for (const item of placedList) {
      minX = Math.min(minX, item.x - item.w / 2);
      maxX = Math.max(maxX, item.x + item.w / 2);
      minY = Math.min(minY, item.y - item.h / 2);
      maxY = Math.max(maxY, item.y + item.h / 2);
    }

    for (const hdr of columnHeaders) {
      minX = Math.min(minX, hdr.x - NODE_W / 2);
      maxX = Math.max(maxX, hdr.x + NODE_W / 2);
      minY = Math.min(minY, hdr.y - 14);
    }

    for (const f of subnetFrames) {
      minX = Math.min(minX, f.x);
      maxX = Math.max(maxX, f.x + f.w);
      minY = Math.min(minY, f.y);
      maxY = Math.max(maxY, f.y + f.h);
    }

    for (const idle of idleSubnets) {
      minX = Math.min(minX, idle.x - idle.w / 2);
      maxX = Math.max(maxX, idle.x + idle.w / 2);
      minY = Math.min(minY, idle.y - idle.h / 2);
      maxY = Math.max(maxY, idle.y + idle.h / 2);
    }

    const activePills = viewMode === "path" ? hopLinks : directConversations;
    for (const link of activePills) {
      minX = Math.min(minX, link.pillX - 46);
      maxX = Math.max(maxX, link.pillX + 46);
      minY = Math.min(minY, link.pillY - 30);
      maxY = Math.max(maxY, link.pillY + 30);
    }

    const padX = 28;
    const padY = 26;
    const contentW = Math.max(1, maxX - minX + padX * 2);
    const contentH = Math.max(1, maxY - minY + padY * 2);

    const svgHeight = isExpanded
      ? Math.max(420, containerSize.height)
      : Math.max(360, Math.min(600, Math.ceil(contentH + 64)));

    // Cap at 1.0 so cards, 1px borders, and typography render crisp at exact 1:1 CSS pixels
    const baseScale = Math.min(1, svgWidth / contentW, svgHeight / contentH);
    const worldCenterX = (minX + maxX) / 2;
    const worldCenterY = (minY + maxY) / 2;

    return { baseScale, worldCenterX, worldCenterY, svgHeight };
  }, [
    columnHeaders,
    containerSize.height,
    directConversations,
    hopLinks,
    idleSubnets,
    isExpanded,
    placedList,
    subnetFrames,
    svgWidth,
    viewMode,
  ]);

  const svgHeight = fitTransform.svgHeight;
  const canvasCenterX = svgWidth / 2;
  const canvasCenterY = svgHeight / 2;
  const effectiveScale = zoom * fitTransform.baseScale;

  const activeFocusIp = hoveredNodeIp ?? selectedIp;
  const activeFocusNode = activeFocusIp ? (placedMap.get(activeFocusIp)?.node ?? null) : null;

  const isLogicalEdgeInFocus = (edge: TopologyEdge): boolean => {
    if (!activeFocusIp) return false;
    if (edge.src_ip === activeFocusIp || edge.dst_ip === activeFocusIp) return true;
    const srcVia = placedMap.get(edge.src_ip)?.node.routed_via_ip ?? null;
    const dstVia = placedMap.get(edge.dst_ip)?.node.routed_via_ip ?? null;
    return srcVia === activeFocusIp || dstVia === activeFocusIp;
  };

  const selectedLogicalLinkKey = useMemo(() => {
    if (!selectedEdgeKey) return null;
    const list = viewMode === "path" ? hopLinks : directConversations;
    const found = list.find((item) =>
      item.logicalEdges.some((e) => `${e.src_ip}->${e.dst_ip}` === selectedEdgeKey),
    );
    return found?.key ?? null;
  }, [directConversations, hopLinks, selectedEdgeKey, viewMode]);

  const connectedIps = useMemo(() => {
    const set = new Set<string>();
    if (!activeFocusIp) return set;
    set.add(activeFocusIp);
    if (activeFocusNode?.routed_via_ip) {
      set.add(activeFocusNode.routed_via_ip);
    }
    for (const n of nodes) {
      if (n.routed_via_ip === activeFocusIp) {
        set.add(n.ip);
      }
    }

    const activeLinks = viewMode === "path" ? hopLinks : directConversations;
    for (const link of activeLinks) {
      const involvesFocus =
        link.leftIp === activeFocusIp ||
        link.rightIp === activeFocusIp ||
        link.logicalEdges.some(
          (e) =>
            e.src_ip === activeFocusIp ||
            e.dst_ip === activeFocusIp ||
            placedMap.get(e.src_ip)?.node.routed_via_ip === activeFocusIp ||
            placedMap.get(e.dst_ip)?.node.routed_via_ip === activeFocusIp,
        );
      if (involvesFocus) {
        set.add(link.leftIp);
        set.add(link.rightIp);
        for (const e of link.logicalEdges) {
          if (
            e.src_ip === activeFocusIp ||
            e.dst_ip === activeFocusIp ||
            placedMap.get(e.src_ip)?.node.routed_via_ip === activeFocusIp ||
            placedMap.get(e.dst_ip)?.node.routed_via_ip === activeFocusIp
          ) {
            set.add(e.src_ip);
            set.add(e.dst_ip);
          }
        }
      }
    }
    return set;
  }, [activeFocusIp, activeFocusNode, directConversations, hopLinks, nodes, placedMap, viewMode]);

  const activeSelectedKey = hoveredLinkKey ?? selectedLogicalLinkKey;

  const activeConversationEndpoints = useMemo(() => {
    const set = new Set<string>();
    if (!activeSelectedKey) return set;
    const list = viewMode === "path" ? hopLinks : directConversations;
    const target = list.find((item) => item.key === activeSelectedKey);
    if (!target) return set;
    set.add(target.leftIp);
    set.add(target.rightIp);
    for (const e of target.logicalEdges) {
      set.add(e.src_ip);
      set.add(e.dst_ip);
    }
    return set;
  }, [activeSelectedKey, directConversations, hopLinks, viewMode]);

  const tooltip = useMemo<ActiveTooltip | null>(() => {
    if (!hoveredLinkKey) return null;
    const list = viewMode === "path" ? hopLinks : directConversations;
    const item = list.find((l) => l.key === hoveredLinkKey);
    if (!item) return null;

    const leftNode = placedMap.get(item.leftIp)?.node;
    const rightNode = placedMap.get(item.rightIp)?.node;
    const leftLabel = leftNode?.alias || item.leftIp;
    const rightLabel = rightNode?.alias || item.rightIp;

    const screenX = Math.min(
      svgWidth - 24,
      Math.max(
        24,
        canvasCenterX + pan.x + (item.pillX - fitTransform.worldCenterX) * effectiveScale,
      ),
    );
    const screenY = Math.min(
      svgHeight - 24,
      Math.max(
        24,
        canvasCenterY + pan.y + (item.pillY - fitTransform.worldCenterY) * effectiveScale,
      ),
    );

    return {
      x: screenX,
      y: screenY,
      title: `${leftLabel} ↔ ${rightLabel}`,
      subtitle: `${item.leftIp} ↔ ${item.rightIp}`,
      totalBytes: item.totalBytes,
      flowCount: item.flowCount,
      forwardLabel: `${leftLabel} → ${rightLabel}`,
      forwardBytes: item.leftToRightBytes,
      reverseLabel: `${rightLabel} → ${leftLabel}`,
      reverseBytes: item.rightToLeftBytes,
      protocols: item.protocols,
      topFlows: item.logicalEdges.slice(0, 3),
    };
  }, [
    canvasCenterX,
    canvasCenterY,
    directConversations,
    effectiveScale,
    fitTransform.worldCenterX,
    fitTransform.worldCenterY,
    hopLinks,
    hoveredLinkKey,
    pan.x,
    pan.y,
    placedMap,
    svgHeight,
    svgWidth,
    viewMode,
  ]);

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

  function handleSelectHopOrDirect(link: HopLink | DirectConversation) {
    const uniquePairs = new Set(
      link.logicalEdges.map((e) =>
        e.src_ip < e.dst_ip ? `${e.src_ip}::${e.dst_ip}` : `${e.dst_ip}::${e.src_ip}`,
      ),
    );
    if (uniquePairs.size === 1 && link.logicalEdges[0]) {
      const top = link.logicalEdges[0];
      const key = `${top.src_ip}->${top.dst_ip}`;
      onSelectIp(null);
      onSelectEdge(selectedEdgeKey === key ? null : key);
      return;
    }
    const leftRole = placedMap.get(link.leftIp)?.node.role;
    const focusIp = leftRole === "hub" ? link.rightIp : link.leftIp;
    onSelectEdge(null);
    onSelectIp(selectedIp === focusIp ? null : focusIp);
  }

  const activeLinks = viewMode === "path" ? hopLinks : directConversations;

  return (
    <>
      {isExpanded && (
        <div
          className="fixed inset-0 z-40 bg-black/60 backdrop-blur-sm"
          onClick={() => setIsExpanded(false)}
        />
      )}
      <div
        className={
          isExpanded
            ? "fixed inset-4 z-50 flex flex-col rounded-xl border border-strong bg-surface p-4 shadow-2xl"
            : "rounded-xl border border-subtle bg-surface p-4 shadow-xs dark:shadow-none"
        }
      >
        {/* Top Bar */}
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-primary">Traffic Topology ({range})</h2>
            <p className="mt-0.5 text-[11px] text-secondary">
              {viewMode === "path"
                ? "Layered forwarding path view (Client → wg0 → Subnet Gateway → LAN)."
                : "Direct conversation links overlaid on the layered layout."}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            {/* Path / Direct Segmented Toggle */}
            <div className="flex items-center gap-0.5 rounded-lg border border-subtle bg-surface-subtle p-1">
              <button
                type="button"
                onClick={() => setViewMode("path")}
                className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-xs font-medium transition ${
                  viewMode === "path"
                    ? "bg-surface text-primary shadow-xs ring-1 ring-subtle"
                    : "text-muted hover:text-primary"
                }`}
              >
                <Route className="h-3 w-3" />
                Path
              </button>
              <button
                type="button"
                onClick={() => setViewMode("direct")}
                className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-xs font-medium transition ${
                  viewMode === "direct"
                    ? "bg-surface text-primary shadow-xs ring-1 ring-subtle"
                    : "text-muted hover:text-primary"
                }`}
              >
                <Share2 className="h-3 w-3" />
                Direct
              </button>
            </div>

            {/* Legend */}
            <div className="flex flex-wrap items-center gap-2.5 text-[11px] text-secondary">
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-1 rounded-full bg-sky-500" />
                wg0 Hub
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-1 rounded-full bg-emerald-500" />
                Online
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-1 rounded-full bg-slate-400 dark:bg-zinc-600" />
                Offline
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-1 rounded-full bg-amber-500" />
                Disabled
              </span>
              {hasRoutedLan && (
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2.5 w-1 rounded-full bg-teal-500" />
                  Routed LAN
                </span>
              )}
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-1 rounded-full bg-indigo-500" />
                External
              </span>
              {hasBroadcastVisible && (
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2.5 w-1 rounded-full bg-slate-400 dark:bg-zinc-500" />
                  Broadcast
                </span>
              )}
            </div>
          </div>
        </div>

        {loading && nodes.length === 0 ? (
          <div
            className={`flex items-center justify-center text-xs text-muted ${
              isExpanded ? "flex-1" : "min-h-[360px]"
            }`}
          >
            Building traffic topology...
          </div>
        ) : nodes.length === 0 ? (
          <div
            className={`flex items-center justify-center rounded-lg border border-dashed border-subtle bg-surface-subtle text-xs text-muted ${
              isExpanded ? "flex-1" : "min-h-[360px]"
            }`}
          >
            No topology nodes or flow edges observed in this time window.
          </div>
        ) : (
          <div
            ref={canvasWrapRef}
            className={`relative overflow-hidden rounded-xl border border-subtle bg-surface-subtle ${
              isExpanded ? "min-h-0 flex-1" : ""
            }`}
          >
            <svg
              ref={svgRef}
              viewBox={`0 0 ${svgWidth} ${svgHeight}`}
              style={{ height: isExpanded ? "100%" : `${svgHeight}px` }}
              className={`block w-full select-none ${dragging ? "cursor-grabbing" : "cursor-grab"}`}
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
                const scaleX = rect && rect.width > 0 ? svgWidth / rect.width : 1;
                const scaleY = rect && rect.height > 0 ? svgHeight / rect.height : 1;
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
                    opacity={isDark ? 0.55 : 0.65}
                  />
                </pattern>

                <radialGradient id="wgscope-bg-glow" cx="50%" cy="50%" r="55%">
                  <stop offset="0%" stopColor={palette.glowInner} />
                  <stop offset="55%" stopColor={palette.glowMid} />
                  <stop offset="100%" stopColor={palette.glowOuter} />
                </radialGradient>

                <filter id="wgscope-card-shadow" x="-12%" y="-18%" width="124%" height="145%">
                  <feDropShadow
                    dx="0"
                    dy="1"
                    stdDeviation="2.5"
                    floodColor="#0f172a"
                    floodOpacity="0.06"
                  />
                </filter>
              </defs>

              {/* Static dot-grid + glow canvas backdrop */}
              <rect
                x={0}
                y={0}
                width={svgWidth}
                height={svgHeight}
                fill="url(#wgscope-dot-grid)"
                onClick={clearSelectionIfNotDragged}
              />
              <rect
                x={0}
                y={0}
                width={svgWidth}
                height={svgHeight}
                fill="url(#wgscope-bg-glow)"
                onClick={clearSelectionIfNotDragged}
              />

              {/* Zoom & Pan Layer */}
              <g
                transform={`translate(${canvasCenterX + pan.x}, ${canvasCenterY + pan.y}) scale(${effectiveScale}) translate(${-fitTransform.worldCenterX}, ${-fitTransform.worldCenterY})`}
              >
                {/* Column Headers */}
                {columnHeaders.map((hdr) => (
                  <text
                    key={hdr.key}
                    x={hdr.x}
                    y={hdr.y}
                    textAnchor="middle"
                    fill={palette.colHeader}
                    className="text-[10px] font-semibold tracking-[0.09em]"
                  >
                    {hdr.label}
                  </text>
                ))}

                {/* Multi-host Subnet Group Frames */}
                {subnetFrames.map((frame) => {
                  const isFocus =
                    activeFocusIp === frame.peerIp ||
                    activeFocusNode?.routed_via_ip === frame.peerIp;
                  const dimmed =
                    activeFocusIp !== null && !isFocus && !connectedIps.has(frame.peerIp);
                  return (
                    <g key={frame.key} opacity={dimmed ? 0.35 : 1}>
                      <rect
                        x={frame.x}
                        y={frame.y}
                        width={frame.w}
                        height={frame.h}
                        rx={12}
                        fill={palette.subnetFrameFill}
                        stroke={isFocus ? palette.cardSelectedStroke : palette.subnetFrameStroke}
                        strokeWidth={isFocus ? 1.4 : 1}
                        strokeDasharray="4 4"
                      />
                      <text
                        x={frame.x + 12}
                        y={frame.y + 15}
                        fill={palette.subnetFrameText}
                        className="font-mono text-[10px] font-semibold"
                      >
                        {frame.cidr}
                      </text>
                    </g>
                  );
                })}

                {/* Static Structural Skeleton Curves */}
                {skeletonLinks.map((sk) => {
                  const coveredByActive =
                    viewMode === "path" ? activeHopKeys.has(sk.key) : activeDirectKeys.has(sk.key);
                  if (coveredByActive && viewMode === "path") return null;
                  const dimmed =
                    activeFocusIp !== null &&
                    sk.peerIp !== activeFocusIp &&
                    !connectedIps.has(sk.peerIp);
                  return (
                    <path
                      key={`sk::${sk.key}`}
                      d={sk.d}
                      fill="none"
                      stroke={sk.isSubnet ? palette.skeletonSubnetStroke : palette.skeletonStroke}
                      strokeWidth={1.15}
                      strokeDasharray="4 5"
                      opacity={dimmed ? 0.16 : viewMode === "direct" ? 0.28 : 0.6}
                      pointerEvents="none"
                    />
                  );
                })}

                {/* Active Traffic Curves (Path Hops or Direct Conversations) */}
                {activeLinks.map((link) => {
                  const isHovered = hoveredLinkKey === link.key;
                  const isSelected = selectedLogicalLinkKey === link.key;
                  const isConnectedToFocus =
                    activeFocusIp !== null &&
                    (link.leftIp === activeFocusIp ||
                      link.rightIp === activeFocusIp ||
                      link.logicalEdges.some(isLogicalEdgeInFocus));

                  const isDimmed =
                    hoveredLinkKey !== null
                      ? !isHovered
                      : activeFocusIp !== null
                        ? !isConnectedToFocus
                        : selectedLogicalLinkKey !== null
                          ? !isSelected
                          : false;

                  const highlighted = isHovered || isSelected || isConnectedToFocus;
                  const baseStroke = highlighted
                    ? palette.edgeActive
                    : isDimmed
                      ? palette.edgeDim
                      : palette.edgeDefault;

                  const pillLabel = formatBytes(link.totalBytes);
                  const pillWidth = Math.max(56, pillLabel.length * 7 + 18);

                  return (
                    <g
                      key={link.key}
                      onMouseEnter={() => setHoveredLinkKey(link.key)}
                      onMouseLeave={() => setHoveredLinkKey(null)}
                    >
                      <path
                        d={link.d}
                        fill="none"
                        stroke={baseStroke}
                        strokeWidth={highlighted ? link.strokeWidth + 0.8 : link.strokeWidth}
                        strokeOpacity={isDimmed ? 0.24 : highlighted ? 0.95 : 0.78}
                        strokeLinecap="round"
                      />

                      {/* Subtle Animated Flow Dash */}
                      {link.totalBytes > 0 && !isDimmed && (
                        <path
                          d={link.d}
                          fill="none"
                          stroke={highlighted ? palette.pulseActive : palette.pulseDefault}
                          strokeWidth={Math.max(1.2, Math.min(2.1, link.strokeWidth * 0.48))}
                          strokeDasharray="5 12"
                          strokeLinecap="round"
                          opacity={highlighted ? 0.95 : 0.65}
                          pointerEvents="none"
                        >
                          <animate
                            attributeName="stroke-dashoffset"
                            from="34"
                            to="0"
                            dur={highlighted ? "1.1s" : "1.9s"}
                            repeatCount="indefinite"
                          />
                        </path>
                      )}

                      {/* Edge Anchor Dots */}
                      {!isDimmed && (
                        <>
                          <circle cx={link.x1} cy={link.y1} r={3} fill={baseStroke} />
                          <circle cx={link.x2} cy={link.y2} r={3} fill={baseStroke} />
                        </>
                      )}

                      {/* Wide Hit Target */}
                      <path
                        d={link.d}
                        fill="none"
                        stroke="transparent"
                        strokeWidth={18}
                        className="cursor-pointer"
                        onMouseDown={(e) => e.stopPropagation()}
                        onClick={(e) => {
                          e.stopPropagation();
                          handleSelectHopOrDirect(link);
                        }}
                      />

                      {/* Merged Traffic Pill */}
                      <g
                        transform={`translate(${link.pillX.toFixed(1)}, ${link.pillY.toFixed(1)})`}
                        className="cursor-pointer"
                        opacity={isDimmed ? 0.25 : 1}
                        onMouseDown={(e) => e.stopPropagation()}
                        onClick={(e) => {
                          e.stopPropagation();
                          handleSelectHopOrDirect(link);
                        }}
                      >
                        <rect
                          x={-pillWidth / 2}
                          y={-11}
                          width={pillWidth}
                          height={22}
                          rx={11}
                          fill={highlighted ? palette.pillActiveFill : palette.pillFill}
                          stroke={highlighted ? palette.pillActiveStroke : palette.pillStroke}
                          strokeWidth={1}
                          filter={!isDark ? "url(#wgscope-card-shadow)" : undefined}
                        />
                        <text
                          y={3.8}
                          textAnchor="middle"
                          fill={highlighted ? palette.pillActiveText : palette.pillText}
                          className="font-mono text-[10.5px] font-semibold"
                        >
                          {pillLabel}
                        </text>
                      </g>
                    </g>
                  );
                })}

                {/* Idle Advertised Subnet Cards */}
                {idleSubnets.map((idle) => {
                  const isSelected = selectedIp === idle.peerIp;
                  const isHovered = hoveredNodeIp === idle.peerIp;
                  const dimmed =
                    activeFocusIp !== null && !connectedIps.has(idle.peerIp) && !isHovered;
                  return (
                    <g
                      key={idle.key}
                      transform={`translate(${idle.x.toFixed(1)}, ${idle.y.toFixed(1)})`}
                      className="cursor-pointer"
                      opacity={dimmed ? 0.3 : 0.9}
                      onMouseDown={(e) => e.stopPropagation()}
                      onMouseEnter={() => setHoveredNodeIp(idle.peerIp)}
                      onMouseLeave={() => setHoveredNodeIp(null)}
                      onClick={(e) => {
                        e.stopPropagation();
                        onSelectEdge(null);
                        onSelectIp(isSelected ? null : idle.peerIp);
                      }}
                    >
                      <rect
                        x={-idle.w / 2}
                        y={-idle.h / 2}
                        width={idle.w}
                        height={idle.h}
                        rx={10}
                        fill={palette.idleSubnetFill}
                        stroke={
                          isSelected
                            ? palette.cardSelectedStroke
                            : isHovered
                              ? palette.cardHoverStroke
                              : palette.idleSubnetStroke
                        }
                        strokeWidth={isSelected || isHovered ? 1.6 : 1}
                        strokeDasharray="4 3"
                      />
                      <rect
                        x={-idle.w / 2 + 4}
                        y={-idle.h / 2 + 10}
                        width={3}
                        height={idle.h - 20}
                        rx={1.5}
                        fill={isDark ? "#14b8a6" : "#0d9488"}
                        opacity={0.75}
                      />
                      <text
                        x={-idle.w / 2 + 18}
                        y={-5}
                        fill={palette.subnetFrameText}
                        className="font-mono text-[11.5px] font-semibold"
                      >
                        {truncateLabel(idle.cidr, 17)}
                      </text>
                      <text
                        x={-idle.w / 2 + 18}
                        y={13}
                        fill={palette.mutedText}
                        className="text-[10px]"
                      >
                        Advertised · Idle
                      </text>
                    </g>
                  );
                })}

                {/* Node Cards (Calm Elevated 2-Row Layout) */}
                {placedList.map((placed) => {
                  const { node, x, y, w, h, transitBytes } = placed;
                  const isSelected = selectedIp === node.ip;
                  const isHovered = hoveredNodeIp === node.ip;
                  const isOnSelectedLink = activeConversationEndpoints.has(node.ip);

                  const effectiveBytes = node.total_bytes + transitBytes;
                  const hasTraffic = effectiveBytes > 0;
                  const isPureTransit = node.total_bytes === 0 && transitBytes > 0;

                  const isDimmed =
                    (activeFocusIp !== null && !connectedIps.has(node.ip) && !isHovered) ||
                    (activeFocusIp === null &&
                      activeSelectedKey !== null &&
                      !isOnSelectedLink &&
                      !isHovered);

                  const idleOfflineFade =
                    activeFocusIp === null &&
                    activeSelectedKey === null &&
                    node.role === "peer" &&
                    !node.online &&
                    !hasTraffic;

                  const cardOpacity = isDimmed ? 0.28 : idleOfflineFade ? 0.82 : 1;

                  const { accent, roleLabel } = getNodeVisualMeta(node, isDark);
                  const { title, subtitle, titleMono } = getCardLabel(node);
                  const trafficLabel = hasTraffic ? formatBytes(effectiveBytes) : "Idle";
                  const rightMeta = isPureTransit ? "transit" : roleLabel;

                  const cardFill = node.role === "hub" ? palette.hubFill : palette.cardFill;
                  let cardStroke = node.role === "hub" ? palette.hubStroke : palette.cardStroke;
                  if (isSelected) {
                    cardStroke = palette.cardSelectedStroke;
                  } else if (isHovered) {
                    cardStroke = palette.cardHoverStroke;
                  }

                  const textStartX = node.role === "hub" ? -w / 2 + 45 : -w / 2 + 28;

                  return (
                    <g
                      key={node.ip}
                      transform={`translate(${x.toFixed(1)}, ${y.toFixed(1)})`}
                      className="cursor-pointer"
                      opacity={cardOpacity}
                      onMouseDown={(e) => e.stopPropagation()}
                      onMouseEnter={() => setHoveredNodeIp(node.ip)}
                      onMouseLeave={() => setHoveredNodeIp(null)}
                      onClick={(e) => {
                        e.stopPropagation();
                        onSelectEdge(null);
                        onSelectIp(isSelected ? null : node.ip);
                      }}
                    >
                      <rect
                        x={-w / 2}
                        y={-h / 2}
                        width={w}
                        height={h}
                        rx={10}
                        fill={cardFill}
                        stroke={cardStroke}
                        strokeWidth={isSelected || isHovered ? 1.8 : 1}
                        filter={!isDark ? "url(#wgscope-card-shadow)" : undefined}
                      />

                      {/* Left 3px Vertical Accent Bar */}
                      <rect
                        x={-w / 2 + 4}
                        y={-h / 2 + 10}
                        width={3}
                        height={h - 20}
                        rx={1.5}
                        fill={accent}
                      />

                      {/* Row 1 Left: Indicator + Title */}
                      {node.role === "hub" ? (
                        <g>
                          <rect
                            x={-w / 2 + 14}
                            y={-17}
                            width={25}
                            height={16}
                            rx={4}
                            fill={palette.hubBadgeFill}
                            stroke={palette.hubBadgeStroke}
                            strokeWidth={0.9}
                          />
                          <text
                            x={-w / 2 + 26.5}
                            y={-5.5}
                            textAnchor="middle"
                            fill={palette.hubBadgeText}
                            className="font-mono text-[9px] font-bold"
                          >
                            wg0
                          </text>
                        </g>
                      ) : node.role === "peer" ? (
                        <circle cx={-w / 2 + 18} cy={-9} r={3.5} fill={accent} />
                      ) : (
                        <rect
                          x={-w / 2 + 14.5}
                          y={-12.5}
                          width={7}
                          height={7}
                          rx={1.5}
                          fill={accent}
                        />
                      )}

                      <text
                        x={textStartX}
                        y={-5}
                        fill={palette.titleText}
                        className={
                          titleMono
                            ? "font-mono text-[11.5px] font-semibold"
                            : "text-[12px] font-semibold"
                        }
                      >
                        {title}
                      </text>

                      {/* Row 1 Right: Traffic Value */}
                      <text
                        x={w / 2 - 12}
                        y={-5}
                        textAnchor="end"
                        fill={hasTraffic ? palette.trafficActiveText : palette.mutedText}
                        className={
                          hasTraffic
                            ? "font-mono text-[11px] font-semibold"
                            : "text-[10px] font-medium"
                        }
                      >
                        {trafficLabel}
                      </text>

                      {/* Row 2 Left: IP / Gateway Subtitle */}
                      <text
                        x={textStartX}
                        y={13}
                        fill={palette.subtitleText}
                        className="font-mono text-[10.5px]"
                      >
                        {truncateLabel(subtitle, 19)}
                      </text>

                      {/* Row 2 Right: Subtle Role / Transit Micro-label */}
                      <text
                        x={w / 2 - 12}
                        y={13}
                        textAnchor="end"
                        fill={isPureTransit ? palette.transitText : palette.mutedText}
                        className="text-[9.5px] font-medium"
                      >
                        {rightMeta}
                      </text>
                    </g>
                  );
                })}
              </g>
            </svg>

            {/* Compact Zoom / Pan / Fullscreen Controls */}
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
                <RotateCcw className="h-3.5 w-3.5" />
              </button>
              <div className="mx-0.5 h-3.5 w-px bg-subtle" />
              <button
                type="button"
                onClick={() => setIsExpanded((v) => !v)}
                title={isExpanded ? "Exit fullscreen (Esc)" : "Expand canvas"}
                aria-label={isExpanded ? "Exit fullscreen" : "Expand canvas"}
                className="rounded p-1.5 text-secondary transition hover:bg-surface-hover hover:text-primary"
              >
                {isExpanded ? (
                  <Minimize2 className="h-3.5 w-3.5" />
                ) : (
                  <Expand className="h-3.5 w-3.5" />
                )}
              </button>
            </div>

            {/* Link Hover Tooltip */}
            {tooltip && (
              <div
                className="pointer-events-none absolute z-20 w-72 rounded-lg border border-strong bg-surface/95 p-3 text-[11px] shadow-2xl backdrop-blur"
                style={{
                  left:
                    tooltip.x > svgWidth * 0.6
                      ? undefined
                      : `${Math.max(2, (tooltip.x / svgWidth) * 100)}%`,
                  right:
                    tooltip.x > svgWidth * 0.6
                      ? `${Math.max(2, ((svgWidth - tooltip.x) / svgWidth) * 100)}%`
                      : undefined,
                  top:
                    tooltip.y > svgHeight * 0.62
                      ? undefined
                      : `${Math.max(4, (tooltip.y / svgHeight) * 100)}%`,
                  bottom:
                    tooltip.y > svgHeight * 0.62
                      ? `${Math.max(4, ((svgHeight - tooltip.y) / svgHeight) * 100)}%`
                      : undefined,
                }}
              >
                <div className="mb-1.5 border-b border-subtle pb-1.5">
                  <div className="truncate font-semibold text-primary">{tooltip.title}</div>
                  <div className="font-mono text-[10px] text-secondary">{tooltip.subtitle}</div>
                </div>

                <div className="space-y-1 font-mono text-[10.5px]">
                  <div className="flex justify-between gap-2">
                    <span className="truncate text-sky-600 dark:text-sky-400">
                      {tooltip.forwardLabel}
                    </span>
                    <span className="shrink-0 text-primary">
                      {formatBytes(tooltip.forwardBytes)}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="truncate text-emerald-600 dark:text-emerald-400">
                      {tooltip.reverseLabel}
                    </span>
                    <span className="shrink-0 text-primary">
                      {formatBytes(tooltip.reverseBytes)}
                    </span>
                  </div>
                  <div className="flex justify-between border-t border-subtle pt-1">
                    <span className="text-muted">
                      Total ({tooltip.flowCount} {tooltip.flowCount === 1 ? "flow" : "flows"})
                    </span>
                    <span className="font-semibold text-primary">
                      {formatBytes(tooltip.totalBytes)}
                    </span>
                  </div>
                </div>

                {tooltip.topFlows.length > 0 && (
                  <div className="mt-2 space-y-1 border-t border-subtle pt-1.5">
                    <div className="text-[9.5px] font-semibold uppercase tracking-wider text-muted">
                      Top End-to-End Flows
                    </div>
                    {tooltip.topFlows.map((e) => (
                      <div
                        key={`${e.src_ip}->${e.dst_ip}`}
                        className="flex items-center justify-between gap-2 font-mono text-[10px]"
                      >
                        <span className="truncate text-secondary">
                          {e.src_alias || e.src_ip} → {e.dst_alias || e.dst_ip}
                        </span>
                        <span className="shrink-0 font-semibold text-primary">
                          {formatBytes(e.total_bytes)}
                        </span>
                      </div>
                    ))}
                  </div>
                )}

                {tooltip.protocols.length > 0 && (
                  <div className="mt-2 flex flex-wrap gap-1 border-t border-subtle pt-1.5">
                    {tooltip.protocols.map((proto) => (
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
    </>
  );
}
