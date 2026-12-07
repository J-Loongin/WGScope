import {
  CheckCircle2,
  Clock,
  Cpu,
  KeyRound,
  PauseCircle,
  ShieldCheck,
  ShieldOff,
  WifiOff,
} from "lucide-react";
import type { DriverMode, InterfaceState, PeerWithRuntime } from "../api/types.ts";
import { derivePeerStatus, formatDateTime, formatExpiryCountdown } from "../utils/format.ts";

export function InterfaceStateBadge({ state }: { state: InterfaceState }) {
  if (state === "up") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
        <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.8)]" />
        UP
      </span>
    );
  }
  if (state === "down") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/30 bg-amber-500/10 px-2.5 py-0.5 text-xs font-medium text-amber-300">
        <span className="h-1.5 w-1.5 rounded-full bg-amber-400" />
        DOWN
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-zinc-700 bg-zinc-800/80 px-2.5 py-0.5 text-xs font-medium text-zinc-400">
      <span className="h-1.5 w-1.5 rounded-full bg-zinc-500" />
      UNCONFIGURED
    </span>
  );
}

export function PeerStatusBadge({ peer }: { peer: PeerWithRuntime }) {
  const status = derivePeerStatus(peer);
  if (status === "online") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
        <CheckCircle2 className="h-3 w-3 text-emerald-400" />
        Online
      </span>
    );
  }
  if (status === "disabled") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/30 bg-amber-500/10 px-2.5 py-0.5 text-xs font-medium text-amber-300">
        <PauseCircle className="h-3 w-3 text-amber-400" />
        Disabled
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-700 bg-slate-800/80 px-2.5 py-0.5 text-xs font-medium text-slate-300">
      <WifiOff className="h-3 w-3 text-slate-400" />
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
          ? "border-rose-500/35 bg-rose-500/15 text-rose-300"
          : isExpiringSoon
            ? "border-amber-500/30 bg-amber-500/10 text-amber-300"
            : "border-zinc-700 bg-zinc-800/80 text-zinc-300"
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
        className="inline-flex items-center gap-1.5 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 text-xs font-medium text-cyan-300"
      >
        <ShieldCheck className="h-3.5 w-3.5 text-cyan-400" />
        nftables Isolation Active
      </span>
    );
  }
  if (enabled && !active) {
    return (
      <span
        title="Isolation enabled in settings, awaiting interface rebuild/activation"
        className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/30 bg-amber-500/10 px-2.5 py-0.5 text-xs font-medium text-amber-300"
      >
        <ShieldOff className="h-3.5 w-3.5 text-amber-400" />
        Isolation Pending
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-zinc-700 bg-zinc-800/80 px-2.5 py-0.5 text-xs font-medium text-zinc-400">
      <ShieldOff className="h-3.5 w-3.5 text-zinc-500" />
      Isolation Off
    </span>
  );
}

export function DriverModeBadge({ mode }: { mode: DriverMode }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-xs font-medium ${
        mode === "mock"
          ? "border-violet-500/30 bg-violet-500/10 text-violet-300"
          : "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
      }`}
    >
      <Cpu className="h-3 w-3" />
      driver:{mode}
    </span>
  );
}

export function PskBadge({ active }: { active: boolean }) {
  if (!active) {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-zinc-800 bg-zinc-900 px-1.5 py-0.5 font-mono text-[11px] text-zinc-500">
        no-psk
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded border border-cyan-500/25 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[11px] text-cyan-300">
      <KeyRound className="h-2.5 w-2.5" />
      PSK
    </span>
  );
}
