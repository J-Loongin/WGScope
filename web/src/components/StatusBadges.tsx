import { Clock, Cpu, KeyRound, ShieldCheck, ShieldOff } from "lucide-react";
import type { DriverMode, InterfaceState, PeerWithRuntime } from "../api/types.ts";
import { derivePeerStatus, formatDateTime, formatExpiryCountdown } from "../utils/format.ts";

export function InterfaceStateBadge({ state }: { state: InterfaceState }) {
  if (state === "up") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-700 dark:text-emerald-300">
        <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
        UP
      </span>
    );
  }
  if (state === "down") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/25 bg-amber-500/10 px-2.5 py-0.5 text-xs font-medium text-amber-700 dark:text-amber-300">
        <span className="h-1.5 w-1.5 rounded-full bg-amber-500" />
        DOWN
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-subtle bg-surface-subtle px-2.5 py-0.5 text-xs font-medium text-muted">
      <span className="h-1.5 w-1.5 rounded-full bg-muted" />
      UNCONFIGURED
    </span>
  );
}

export function PeerStatusBadge({ peer }: { peer: PeerWithRuntime }) {
  const status = derivePeerStatus(peer);
  if (status === "online") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-700 dark:text-emerald-300">
        <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
        Online
      </span>
    );
  }
  if (status === "disabled") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/25 bg-amber-500/10 px-2.5 py-0.5 text-xs font-medium text-amber-700 dark:text-amber-300">
        <span className="h-1.5 w-1.5 rounded-full bg-amber-500" />
        Disabled
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-subtle bg-surface-subtle px-2.5 py-0.5 text-xs font-medium text-secondary">
      <span className="h-1.5 w-1.5 rounded-full bg-muted" />
      Offline
    </span>
  );
}

export function PeerExpiryBadge({ peer }: { peer: PeerWithRuntime }) {
  const label = formatExpiryCountdown(peer.expires_at, peer.expired);
  if (!label) {
    return null;
  }

  const isExpired =
    peer.expired || (peer.expires_at !== null && Date.parse(peer.expires_at) <= Date.now());
  const isExpiringSoon =
    !isExpired &&
    peer.expires_at !== null &&
    Date.parse(peer.expires_at) - Date.now() < 24 * 60 * 60 * 1000;

  return (
    <span
      title={peer.expires_at ? `Expires: ${formatDateTime(peer.expires_at)}` : undefined}
      className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-medium ${
        isExpired
          ? "border-rose-500/25 bg-rose-500/10 text-rose-700 dark:text-rose-300"
          : isExpiringSoon
            ? "border-amber-500/25 bg-amber-500/10 text-amber-700 dark:text-amber-300"
            : "border-subtle bg-surface-subtle text-secondary"
      }`}
    >
      <Clock className="h-3 w-3" />
      {label}
    </span>
  );
}

export function IsolationBadge({ enabled, active }: { enabled: boolean; active: boolean }) {
  if (enabled && active) {
    return (
      <span
        title="nftables client-to-client isolation is active"
        className="inline-flex items-center gap-1.5 rounded-full border border-subtle bg-surface-subtle px-2.5 py-0.5 text-xs font-medium text-secondary"
      >
        <ShieldCheck className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
        Isolation Active
      </span>
    );
  }
  if (enabled && !active) {
    return (
      <span
        title="Isolation enabled in settings, awaiting interface rebuild/activation"
        className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/25 bg-amber-500/10 px-2.5 py-0.5 text-xs font-medium text-amber-700 dark:text-amber-300"
      >
        <ShieldOff className="h-3.5 w-3.5 text-amber-600 dark:text-amber-400" />
        Isolation Pending
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-subtle bg-surface-subtle px-2.5 py-0.5 text-xs font-medium text-muted">
      <ShieldOff className="h-3.5 w-3.5 text-muted" />
      Isolation Off
    </span>
  );
}

export function DriverModeBadge({ mode }: { mode: DriverMode }) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-subtle bg-surface-subtle px-2.5 py-0.5 font-mono text-[11px] font-medium text-secondary">
      <Cpu className="h-3 w-3 text-muted" />
      driver:{mode}
    </span>
  );
}

export function PskBadge({ active }: { active: boolean }) {
  if (!active) {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-subtle bg-surface-subtle px-1.5 py-0.5 font-mono text-[11px] text-muted">
        no-psk
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded border border-subtle bg-surface-subtle px-1.5 py-0.5 font-mono text-[11px] text-secondary">
      <KeyRound className="h-2.5 w-2.5 text-muted" />
      PSK
    </span>
  );
}
