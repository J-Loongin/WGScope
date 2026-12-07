import type { PeerWithRuntime } from "../api/types.ts";

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return "0 B";
  }
  const units = ["B", "KB", "MB", "GB", "TB"];
  const exponent = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / 1024 ** exponent;
  if (exponent === 0) {
    return `${Math.round(value)} B`;
  }
  return `${value >= 100 ? value.toFixed(0) : value >= 10 ? value.toFixed(1) : value.toFixed(2)} ${units[exponent]}`;
}

export function formatRelativeTime(isoString: string | null): string {
  if (!isoString) {
    return "Never";
  }
  const timestamp = Date.parse(isoString);
  if (Number.isNaN(timestamp)) {
    return isoString;
  }
  const diffSeconds = Math.floor((Date.now() - timestamp) / 1000);
  if (diffSeconds < 5) {
    return "Just now";
  }
  if (diffSeconds < 60) {
    return `${diffSeconds}s ago`;
  }
  const diffMinutes = Math.floor(diffSeconds / 60);
  if (diffMinutes < 60) {
    return `${diffMinutes}m ago`;
  }
  const diffHours = Math.floor(diffMinutes / 60);
  if (diffHours < 24) {
    return `${diffHours}h ago`;
  }
  const diffDays = Math.floor(diffHours / 24);
  return `${diffDays}d ago`;
}

export function formatExpiryCountdown(expiresAt: string | null, expired: boolean): string | null {
  if (!expiresAt) {
    return null;
  }
  const timestamp = Date.parse(expiresAt);
  if (Number.isNaN(timestamp)) {
    return expired ? "Expired" : expiresAt;
  }
  const diffMs = timestamp - Date.now();
  if (expired || diffMs <= 0) {
    return "Expired";
  }
  const diffMinutes = Math.floor(diffMs / 60_000);
  if (diffMinutes < 1) {
    return "Expires in <1m";
  }
  if (diffMinutes < 60) {
    return `Expires in ${diffMinutes}m`;
  }
  const diffHours = Math.floor(diffMinutes / 60);
  if (diffHours < 24) {
    return `Expires in ${diffHours}h`;
  }
  const diffDays = Math.floor(diffHours / 24);
  return `Expires in ${diffDays}d`;
}

export function formatDateTime(isoString: string | null): string {
  if (!isoString) {
    return "—";
  }
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) {
    return isoString;
  }
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

export function derivePeerStatus(peer: PeerWithRuntime): "online" | "offline" | "disabled" {
  if (!peer.enabled) {
    return "disabled";
  }
  return peer.runtime.online ? "online" : "offline";
}

export function truncateKey(key: string | null, keep = 10): string {
  if (!key) {
    return "—";
  }
  if (key.length <= keep * 2 + 3) {
    return key;
  }
  return `${key.slice(0, keep)}...${key.slice(-keep)}`;
}

export function sanitizeFilename(name: string): string {
  const cleaned = name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return cleaned || "wg-client";
}
