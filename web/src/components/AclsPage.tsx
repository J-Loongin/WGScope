import {
  AlertTriangle,
  ArrowLeftRight,
  ArrowRight,
  Check,
  Edit3,
  Flame,
  Layers,
  Plus,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Users,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { ApiError, api } from "../api/client.ts";
import type {
  AclEndpointType,
  AclProtocol,
  FirewallDropCounter,
  FirewallDropRecord,
  FlowProtoFilter,
  PeerAclView,
  PeerGroupView,
  PeerWithRuntime,
} from "../api/types.ts";
import { formatBytes, formatDateTime, formatRelativeTime } from "../utils/format.ts";
import { SelectDropdown, type SelectOption } from "./SelectDropdown.tsx";

interface AclsPageProps {
  onNavigateToInterface: () => void;
}

type AclsTab = "rules" | "groups" | "drops";

interface AclDraft {
  srcType: AclEndpointType;
  srcId: string;
  dstType: AclEndpointType;
  dstId: string;
  proto: AclProtocol;
  dstPort: string;
  bidirectional: boolean;
  remark: string;
}

const PROTOCOL_OPTIONS: SelectOption[] = [
  { value: "any", label: "ANY (All L3/L4)", sublabel: "TCP, UDP, ICMP and all IP protocols" },
  { value: "tcp", label: "TCP", sublabel: "Optional destination port" },
  { value: "udp", label: "UDP", sublabel: "Optional destination port" },
  { value: "icmp", label: "ICMP", sublabel: "Ping / diagnostic traffic" },
];

const DROP_PROTO_OPTIONS: SelectOption[] = [
  { value: "all", label: "All protocols" },
  { value: "TCP", label: "TCP" },
  { value: "UDP", label: "UDP" },
  { value: "ICMP", label: "ICMP" },
];

const PORT_PRESETS = [
  { port: "22", label: "22 · SSH", proto: "tcp" as AclProtocol },
  { port: "53", label: "53 · DNS", proto: "udp" as AclProtocol },
  { port: "80", label: "80 · HTTP", proto: "tcp" as AclProtocol },
  { port: "443", label: "443 · HTTPS", proto: "tcp" as AclProtocol },
  { port: "3389", label: "3389 · RDP", proto: "tcp" as AclProtocol },
  { port: "5432", label: "5432 · PG", proto: "tcp" as AclProtocol },
];

function normalizeDropProto(proto: string): AclProtocol {
  const upper = proto.trim().toUpperCase();
  if (upper === "TCP") return "tcp";
  if (upper === "UDP") return "udp";
  if (upper === "ICMP") return "icmp";
  return "any";
}

function formatRuleProtoBadge(proto: AclProtocol, dstPort: number | null): string {
  const upper = proto.toUpperCase();
  if ((proto === "tcp" || proto === "udp") && dstPort !== null) {
    return `${upper} :${dstPort}`;
  }
  return upper;
}

function endpointBadgeClass(type: AclEndpointType): string {
  if (type === "group") {
    return "border-sky-500/30 bg-sky-500/10 text-sky-600 dark:text-sky-300";
  }
  return "border-strong bg-surface-subtle text-secondary";
}

function dropProtoBadgeClass(proto: string): string {
  switch (proto.toUpperCase()) {
    case "TCP":
      return "border-sky-500/25 bg-sky-500/10 text-sky-600 dark:text-sky-300";
    case "UDP":
      return "border-amber-500/25 bg-amber-500/10 text-amber-600 dark:text-amber-300";
    case "ICMP":
      return "border-emerald-500/25 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300";
    default:
      return "border-strong bg-surface-subtle text-secondary";
  }
}

export function AclsPage({ onNavigateToInterface }: AclsPageProps) {
  const [activeTab, setActiveTab] = useState<AclsTab>("rules");

  const [rules, setRules] = useState<PeerAclView[]>([]);
  const [groups, setGroups] = useState<PeerGroupView[]>([]);
  const [peers, setPeers] = useState<PeerWithRuntime[]>([]);
  const [isolateClients, setIsolateClients] = useState(false);
  const [nftActive, setNftActive] = useState(false);
  const [ipForwardEnabled, setIpForwardEnabled] = useState(false);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [bannerMsg, setBannerMsg] = useState<string | null>(null);

  const [drops, setDrops] = useState<FirewallDropRecord[]>([]);
  const [dropsTotal, setDropsTotal] = useState(0);
  const [dropsCounter, setDropsCounter] = useState<FirewallDropCounter>({ packets: 0, bytes: 0 });
  const [dropsLoggingActive, setDropsLoggingActive] = useState(false);
  const [dropProtoFilter, setDropProtoFilter] = useState<FlowProtoFilter>("all");
  const [dropSearch, setDropSearch] = useState("");
  const [dropOffset, setDropOffset] = useState(0);
  const [dropsLoading, setDropsLoading] = useState(false);
  const [clearingDrops, setClearingDrops] = useState(false);

  const [createDraft, setCreateDraft] = useState<AclDraft | null>(null);
  const [editingRule, setEditingRule] = useState<PeerAclView | null>(null);
  const [deletingRule, setDeletingRule] = useState<PeerAclView | null>(null);
  const [togglingRuleId, setTogglingRuleId] = useState<string | null>(null);

  const [groupModalState, setGroupModalState] = useState<
    { mode: "create" } | { mode: "edit"; group: PeerGroupView } | null
  >(null);
  const [deletingGroup, setDeletingGroup] = useState<PeerGroupView | null>(null);

  const loadCore = useCallback(async () => {
    setError(null);
    try {
      const [aclRes, groupRes, peerRes] = await Promise.all([
        api.listAcls(),
        api.listGroups(),
        api.listPeers("", "all"),
      ]);
      setRules(aclRes.items);
      setIsolateClients(aclRes.nft_isolate_clients);
      setNftActive(aclRes.nft_active);
      setIpForwardEnabled(aclRes.ip_forward_enabled);
      setGroups(groupRes.items);
      setPeers(peerRes.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load firewall data");
    } finally {
      setLoading(false);
    }
  }, []);

  const loadDrops = useCallback(async () => {
    setDropsLoading(true);
    try {
      const res = await api.listDrops({
        proto: dropProtoFilter,
        q: dropSearch,
        limit: 50,
        offset: dropOffset,
      });
      setDrops(res.items);
      setDropsTotal(res.total);
      setDropsCounter(res.counter);
      setDropsLoggingActive(res.logging_active);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load blocked traffic");
    } finally {
      setDropsLoading(false);
    }
  }, [dropProtoFilter, dropSearch, dropOffset]);

  useEffect(() => {
    void loadCore();
  }, [loadCore]);

  useEffect(() => {
    void loadDrops();
  }, [loadDrops]);

  const handleToggleRule = async (rule: PeerAclView) => {
    setTogglingRuleId(rule.id);
    setError(null);
    try {
      await api.updateAcl(rule.id, { enabled: !rule.enabled });
      await loadCore();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update ACL rule");
    } finally {
      setTogglingRuleId(null);
    }
  };

  const handleClearDrops = async () => {
    setClearingDrops(true);
    setError(null);
    try {
      await api.clearDrops();
      setDropOffset(0);
      await loadDrops();
      setBannerMsg("Blocked traffic audit log cleared.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to clear blocked traffic");
    } finally {
      setClearingDrops(false);
    }
  };

  const openBlankCreateRule = () => {
    setCreateDraft({
      srcType: peers.length > 0 ? "peer" : "group",
      srcId: peers[0]?.id ?? groups[0]?.id ?? "",
      dstType: peers.length > 1 ? "peer" : groups.length > 0 ? "group" : "peer",
      dstId: peers[1]?.id ?? groups[0]?.id ?? peers[0]?.id ?? "",
      proto: "any",
      dstPort: "",
      bidirectional: true,
      remark: "",
    });
  };

  const openAllowFromDrop = (row: FirewallDropRecord) => {
    if (!row.src_peer_id || !row.dst_peer_id || row.src_peer_id === row.dst_peer_id) {
      return;
    }
    const normalizedProto = normalizeDropProto(row.proto);
    const supportsPort = normalizedProto === "tcp" || normalizedProto === "udp";
    setCreateDraft({
      srcType: "peer",
      srcId: row.src_peer_id,
      dstType: "peer",
      dstId: row.dst_peer_id,
      proto: normalizedProto,
      dstPort: supportsPort && row.dst_port > 0 ? String(row.dst_port) : "",
      bidirectional: false,
      remark: `Allow from drop audit (${row.src_alias || row.src_ip} -> ${row.dst_alias || row.dst_ip})`,
    });
  };

  const activeExpandedPairs = useMemo(
    () =>
      rules.reduce(
        (sum, r) => (r.active_in_firewall ? sum + Math.max(0, r.expanded_pair_count) : sum),
        0,
      ),
    [rules],
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <div>
          <h1 className="text-xl font-semibold text-primary">Firewall & ACLs</h1>
          <p className="mt-1 text-sm text-secondary">
            Manage peer & group whitelist rules, peer groups, and inspect dropped packet audit logs.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={() => {
              void loadCore();
              void loadDrops();
            }}
            className="inline-flex items-center gap-1.5 rounded-lg border border-strong bg-surface-subtle px-3 py-2 text-xs font-medium text-primary transition hover:bg-surface-hover"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
          <button
            type="button"
            onClick={() => setGroupModalState({ mode: "create" })}
            className="inline-flex items-center gap-1.5 rounded-lg border border-strong bg-surface-subtle px-3.5 py-2 text-xs font-medium text-primary transition hover:bg-surface-hover"
          >
            <Users className="h-3.5 w-3.5 text-sky-500" />
            New Group
          </button>
          <button
            type="button"
            onClick={openBlankCreateRule}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3.5 py-2 text-xs font-medium text-white shadow-sm transition hover:bg-sky-400"
          >
            <Plus className="h-3.5 w-3.5" />
            Add ACL Rule
          </button>
        </div>
      </div>

      {/* Status Summary Cards */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-subtle bg-surface p-4 shadow-sm">
          <div className="flex items-center justify-between text-xs text-muted">
            <span>nftables Isolation</span>
            <Shield className="h-4 w-4 text-sky-500" />
          </div>
          <div className="mt-2 flex items-center gap-2">
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                nftActive
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300"
                  : "border-strong bg-surface-subtle text-secondary"
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  nftActive ? "bg-emerald-500" : "bg-zinc-400"
                }`}
              />
              {nftActive ? "Enforcing" : isolateClients ? "Pending sync" : "Disabled"}
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-subtle bg-surface p-4 shadow-sm">
          <div className="flex items-center justify-between text-xs text-muted">
            <span>IPv4 Forwarding</span>
            <Layers className="h-4 w-4 text-emerald-500" />
          </div>
          <div className="mt-2 flex items-center gap-2">
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                ipForwardEnabled
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300"
                  : "border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-300"
              }`}
            >
              {ipForwardEnabled ? "Enabled (ip_forward=1)" : "Disabled (ip_forward=0)"}
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-subtle bg-surface p-4 shadow-sm">
          <div className="flex items-center justify-between text-xs text-muted">
            <span>Active Rule Expansion</span>
            <ShieldCheck className="h-4 w-4 text-sky-500" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-lg font-semibold text-primary">{rules.length}</span>
            <span className="text-xs text-secondary">
              rules · {activeExpandedPairs} live CIDR pairs · {groups.length} groups
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-subtle bg-surface p-4 shadow-sm">
          <div className="flex items-center justify-between text-xs text-muted">
            <span>Kernel Drop Counter</span>
            <Flame className="h-4 w-4 text-rose-500" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-lg font-semibold text-primary">
              {dropsCounter.packets.toLocaleString()}
            </span>
            <span className="text-xs text-secondary">pkts · {formatBytes(dropsCounter.bytes)}</span>
          </div>
        </div>
      </div>

      {/* Warning banners */}
      {(!isolateClients || !ipForwardEnabled) && (
        <div className="flex flex-col justify-between gap-3 rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm sm:flex-row sm:items-center">
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" />
            <div className="text-xs text-primary">
              <p className="font-semibold">
                {!ipForwardEnabled
                  ? "Kernel IPv4 forwarding is disabled — inter-peer and subnet routing will not pass."
                  : "Client isolation is disabled — all peers can currently talk without whitelist checks."}
              </p>
              <p className="mt-0.5 text-secondary">
                Enable both Client Isolation (nftables) and IPv4 Forwarding in Interface Settings to
                enforce whitelist ACLs and drop logging.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onNavigateToInterface}
            className="shrink-0 rounded-lg border border-amber-500/40 bg-surface px-3 py-1.5 text-xs font-medium text-primary transition hover:bg-surface-hover"
          >
            Open Interface Settings
          </button>
        </div>
      )}

      {error && (
        <div className="flex items-center justify-between gap-3 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-600 dark:text-rose-300">
          <span>{error}</span>
          <button
            type="button"
            onClick={() => setError(null)}
            className="text-muted hover:text-primary"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      )}

      {bannerMsg && (
        <div className="flex items-center justify-between gap-3 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-600 dark:text-emerald-300">
          <span>{bannerMsg}</span>
          <button
            type="button"
            onClick={() => setBannerMsg(null)}
            className="text-muted hover:text-primary"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      )}

      {/* Navigation Tabs */}
      <div className="flex flex-wrap items-center gap-2 border-b border-subtle pb-2">
        <button
          type="button"
          onClick={() => setActiveTab("rules")}
          className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-medium transition ${
            activeTab === "rules"
              ? "bg-sky-500/15 text-sky-600 ring-1 ring-sky-500/30 dark:text-sky-300"
              : "text-secondary hover:bg-surface-hover hover:text-primary"
          }`}
        >
          <ShieldCheck className="h-3.5 w-3.5" />
          Whitelist Rules
          <span className="rounded-full bg-surface-subtle px-2 py-0.5 text-[11px] font-semibold text-primary">
            {rules.length}
          </span>
        </button>

        <button
          type="button"
          onClick={() => setActiveTab("groups")}
          className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-medium transition ${
            activeTab === "groups"
              ? "bg-sky-500/15 text-sky-600 ring-1 ring-sky-500/30 dark:text-sky-300"
              : "text-secondary hover:bg-surface-hover hover:text-primary"
          }`}
        >
          <Users className="h-3.5 w-3.5" />
          Peer Groups
          <span className="rounded-full bg-surface-subtle px-2 py-0.5 text-[11px] font-semibold text-primary">
            {groups.length}
          </span>
        </button>

        <button
          type="button"
          onClick={() => setActiveTab("drops")}
          className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-medium transition ${
            activeTab === "drops"
              ? "bg-rose-500/15 text-rose-600 ring-1 ring-rose-500/30 dark:text-rose-300"
              : "text-secondary hover:bg-surface-hover hover:text-primary"
          }`}
        >
          <ShieldAlert className="h-3.5 w-3.5" />
          Blocked Traffic
          <span className="rounded-full bg-surface-subtle px-2 py-0.5 text-[11px] font-semibold text-primary">
            {dropsTotal}
          </span>
        </button>
      </div>

      {/* TAB 1: Whitelist Rules */}
      {activeTab === "rules" && (
        <div className="rounded-xl border border-subtle bg-surface shadow-sm">
          {loading ? (
            <div className="p-10 text-center text-sm text-secondary">Loading ACL rules...</div>
          ) : rules.length === 0 ? (
            <div className="flex flex-col items-center justify-center p-12 text-center">
              <Shield className="h-10 w-10 text-muted" />
              <h3 className="mt-3 text-sm font-semibold text-primary">
                No ACL whitelist rules yet
              </h3>
              <p className="mt-1 max-w-md text-xs text-secondary">
                Create a peer-to-peer, peer-to-group, or intra-group whitelist rule to permit
                traffic while isolation is active.
              </p>
              <button
                type="button"
                onClick={openBlankCreateRule}
                className="mt-4 inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3.5 py-2 text-xs font-medium text-white transition hover:bg-sky-400"
              >
                <Plus className="h-3.5 w-3.5" />
                Add ACL Rule
              </button>
            </div>
          ) : (
            <div className="divide-y divide-subtle">
              {rules.map((rule) => (
                <div
                  key={rule.id}
                  className="flex flex-col justify-between gap-4 p-4 transition hover:bg-surface-subtle/50 lg:flex-row lg:items-center"
                >
                  <div className="min-w-0 flex-1 space-y-2">
                    <div className="flex flex-wrap items-center gap-2">
                      {/* Source Endpoint */}
                      <div className="inline-flex items-center gap-1.5 rounded-lg border border-subtle bg-surface-subtle px-2.5 py-1">
                        <span
                          className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${endpointBadgeClass(rule.src_type)}`}
                        >
                          {rule.src_type}
                        </span>
                        <span className="text-xs font-medium text-primary">{rule.src_label}</span>
                        {rule.src_sublabel && (
                          <span className="font-mono text-[11px] text-muted">
                            {rule.src_sublabel}
                          </span>
                        )}
                      </div>

                      <span
                        className="text-muted"
                        title={rule.bidirectional ? "Bidirectional" : "Unidirectional"}
                      >
                        {rule.bidirectional ? (
                          <ArrowLeftRight className="h-3.5 w-3.5 text-sky-500" />
                        ) : (
                          <ArrowRight className="h-3.5 w-3.5 text-secondary" />
                        )}
                      </span>

                      {/* Destination Endpoint */}
                      <div className="inline-flex items-center gap-1.5 rounded-lg border border-subtle bg-surface-subtle px-2.5 py-1">
                        <span
                          className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${endpointBadgeClass(rule.dst_type)}`}
                        >
                          {rule.dst_type}
                        </span>
                        <span className="text-xs font-medium text-primary">{rule.dst_label}</span>
                        {rule.dst_sublabel && (
                          <span className="font-mono text-[11px] text-muted">
                            {rule.dst_sublabel}
                          </span>
                        )}
                      </div>

                      {/* Protocol / Port */}
                      <span className="rounded-md border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 font-mono text-[11px] font-medium text-sky-600 dark:text-sky-300">
                        {formatRuleProtoBadge(rule.proto, rule.dst_port)}
                      </span>

                      {/* Expansion count */}
                      <span className="rounded-md border border-subtle bg-surface-subtle px-2 py-0.5 text-[11px] text-secondary">
                        {rule.expanded_pair_count}{" "}
                        {rule.expanded_pair_count === 1 ? "CIDR pair" : "CIDR pairs"}
                      </span>

                      {/* Firewall activation badge */}
                      {!rule.enabled ? (
                        <span className="rounded-full border border-strong bg-surface-subtle px-2 py-0.5 text-[11px] text-muted">
                          Disabled
                        </span>
                      ) : rule.active_in_firewall ? (
                        <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-600 dark:text-emerald-300">
                          Active in nftables
                        </span>
                      ) : (
                        <span className="rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-600 dark:text-amber-300">
                          Inactive (no active pairs)
                        </span>
                      )}
                    </div>

                    {rule.remark && <p className="text-xs text-secondary">{rule.remark}</p>}
                  </div>

                  <div className="flex shrink-0 items-center gap-2">
                    <button
                      type="button"
                      disabled={togglingRuleId === rule.id}
                      onClick={() => void handleToggleRule(rule)}
                      className={`rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
                        rule.enabled
                          ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-600 hover:bg-emerald-500/20 dark:text-emerald-300"
                          : "border-strong bg-surface-subtle text-secondary hover:bg-surface-hover hover:text-primary"
                      }`}
                    >
                      {rule.enabled ? "Enabled" : "Disabled"}
                    </button>
                    <button
                      type="button"
                      onClick={() => setEditingRule(rule)}
                      title="Edit ACL rule"
                      className="rounded-lg border border-strong bg-surface-subtle p-1.5 text-secondary transition hover:bg-surface-hover hover:text-primary"
                    >
                      <Edit3 className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => setDeletingRule(rule)}
                      title="Delete ACL rule"
                      className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-1.5 text-rose-600 transition hover:bg-rose-500/20 dark:text-rose-300"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* TAB 2: Peer Groups */}
      {activeTab === "groups" && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-subtle bg-surface p-4 shadow-sm">
            <div>
              <h2 className="text-sm font-semibold text-primary">Reusable Security Groups</h2>
              <p className="mt-0.5 text-xs text-secondary">
                Assign peers to one or more groups. Group ACL rules automatically expand across all
                enabled members and their advertised subnets.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setGroupModalState({ mode: "create" })}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3.5 py-2 text-xs font-medium text-white transition hover:bg-sky-400"
            >
              <Plus className="h-3.5 w-3.5" />
              Create Group
            </button>
          </div>

          {groups.length === 0 ? (
            <div className="rounded-xl border border-subtle bg-surface p-12 text-center shadow-sm">
              <Users className="mx-auto h-10 w-10 text-muted" />
              <h3 className="mt-3 text-sm font-semibold text-primary">No peer groups defined</h3>
              <p className="mt-1 text-xs text-secondary">
                Create groups such as <span className="font-mono">engineering</span>,{" "}
                <span className="font-mono">prod-db</span>, or{" "}
                <span className="font-mono">edge-routers</span> to simplify policy management.
              </p>
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              {groups.map((group) => (
                <div
                  key={group.id}
                  className="flex flex-col justify-between rounded-xl border border-subtle bg-surface p-4 shadow-sm"
                >
                  <div>
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="inline-flex items-center rounded-md border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-xs font-semibold text-sky-600 dark:text-sky-300">
                            {group.name}
                          </span>
                          <span className="text-xs text-muted">
                            {group.member_count} {group.member_count === 1 ? "member" : "members"}
                          </span>
                        </div>
                        {group.description && (
                          <p className="mt-1.5 text-xs text-secondary">{group.description}</p>
                        )}
                      </div>

                      <div className="flex shrink-0 items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => setGroupModalState({ mode: "edit", group })}
                          title="Edit group"
                          className="rounded-lg border border-strong bg-surface-subtle p-1.5 text-secondary transition hover:bg-surface-hover hover:text-primary"
                        >
                          <Edit3 className="h-3.5 w-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => setDeletingGroup(group)}
                          title="Delete group"
                          className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-1.5 text-rose-600 transition hover:bg-rose-500/20 dark:text-rose-300"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </div>

                    <div className="mt-3 flex flex-wrap gap-1.5">
                      {group.members.length === 0 ? (
                        <span className="text-xs italic text-muted">No members assigned</span>
                      ) : (
                        group.members.map((member) => (
                          <span
                            key={member.peer_id}
                            className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] ${
                              member.enabled
                                ? "border-subtle bg-surface-subtle text-primary"
                                : "border-subtle bg-surface-subtle/40 text-muted line-through"
                            }`}
                          >
                            <span>{member.alias}</span>
                            <span className="font-mono text-[10px] text-muted">
                              {member.tunnel_ip}
                            </span>
                          </span>
                        ))
                      )}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* TAB 3: Blocked Traffic */}
      {activeTab === "drops" && (
        <div className="space-y-4">
          <div className="flex flex-col justify-between gap-3 rounded-xl border border-subtle bg-surface p-4 shadow-sm lg:flex-row lg:items-center">
            <div className="flex flex-wrap items-center gap-2.5">
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium ${
                  dropsLoggingActive
                    ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300"
                    : "border-strong bg-surface-subtle text-secondary"
                }`}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    dropsLoggingActive ? "bg-emerald-500" : "bg-zinc-400"
                  }`}
                />
                {dropsLoggingActive ? "WGSCOPE_DROP logging active" : "Drop logging inactive"}
              </span>
              <span className="text-xs text-secondary">
                Kernel counter:{" "}
                <strong className="text-primary">{dropsCounter.packets.toLocaleString()}</strong>{" "}
                packets ({formatBytes(dropsCounter.bytes)})
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <div className="relative min-w-[200px] flex-1 sm:w-56">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
                <input
                  type="text"
                  value={dropSearch}
                  onChange={(e) => {
                    setDropSearch(e.target.value);
                    setDropOffset(0);
                  }}
                  placeholder="Filter IP, alias, port..."
                  className="w-full rounded-lg border border-strong bg-input py-1.5 pl-8 pr-3 text-xs text-primary placeholder-muted focus:border-sky-500 focus:outline-none"
                />
              </div>

              <div className="w-40">
                <SelectDropdown
                  value={dropProtoFilter}
                  options={DROP_PROTO_OPTIONS}
                  onChange={(val) => {
                    setDropProtoFilter(val as FlowProtoFilter);
                    setDropOffset(0);
                  }}
                />
              </div>

              <button
                type="button"
                onClick={() => void loadDrops()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-strong bg-surface-subtle px-3 py-1.5 text-xs font-medium text-primary transition hover:bg-surface-hover"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${dropsLoading ? "animate-spin" : ""}`} />
                Refresh
              </button>

              <button
                type="button"
                disabled={clearingDrops || dropsTotal === 0}
                onClick={() => void handleClearDrops()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-600 transition hover:bg-rose-500/20 disabled:opacity-50 dark:text-rose-300"
              >
                <Trash2 className="h-3.5 w-3.5" />
                Clear Log
              </button>
            </div>
          </div>

          <div className="overflow-hidden rounded-xl border border-subtle bg-surface shadow-sm">
            {dropsLoading && drops.length === 0 ? (
              <div className="p-10 text-center text-sm text-secondary">
                Loading dropped packet log...
              </div>
            ) : drops.length === 0 ? (
              <div className="p-12 text-center">
                <ShieldCheck className="mx-auto h-10 w-10 text-emerald-500/70" />
                <h3 className="mt-3 text-sm font-semibold text-primary">
                  No blocked packets recorded
                </h3>
                <p className="mt-1 text-xs text-secondary">
                  Dropped packets matching <span className="font-mono">WGSCOPE_DROP</span> appear
                  here every few seconds when client isolation is active.
                </p>
              </div>
            ) : (
              <>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-subtle bg-surface-subtle text-[11px] uppercase tracking-wider text-muted">
                      <tr>
                        <th className="px-4 py-3 font-medium">Time</th>
                        <th className="px-4 py-3 font-medium">Source</th>
                        <th className="px-4 py-3 font-medium">Destination</th>
                        <th className="px-4 py-3 font-medium">Protocol</th>
                        <th className="px-4 py-3 font-medium">Bytes</th>
                        <th className="px-4 py-3 text-right font-medium">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-subtle">
                      {drops.map((row) => {
                        const canOneClickAllow =
                          Boolean(row.src_peer_id && row.dst_peer_id) &&
                          row.src_peer_id !== row.dst_peer_id;
                        return (
                          <tr key={row.id} className="transition hover:bg-surface-subtle/50">
                            <td
                              className="whitespace-nowrap px-4 py-3 text-secondary"
                              title={formatDateTime(row.occurred_at)}
                            >
                              {formatRelativeTime(row.occurred_at)}
                            </td>
                            <td className="px-4 py-3">
                              <div className="font-medium text-primary">
                                {row.src_alias || row.src_ip}
                              </div>
                              <div className="font-mono text-[11px] text-muted">
                                {row.src_ip}
                                {row.src_port > 0 ? `:${row.src_port}` : ""}
                              </div>
                            </td>
                            <td className="px-4 py-3">
                              <div className="font-medium text-primary">
                                {row.dst_alias || row.dst_ip}
                              </div>
                              <div className="font-mono text-[11px] text-muted">
                                {row.dst_ip}
                                {row.dst_port > 0 ? `:${row.dst_port}` : ""}
                              </div>
                            </td>
                            <td className="whitespace-nowrap px-4 py-3">
                              <span
                                className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[11px] font-medium ${dropProtoBadgeClass(row.proto)}`}
                              >
                                {row.proto}
                                {row.dst_port > 0 ? ` :${row.dst_port}` : ""}
                              </span>
                            </td>
                            <td className="whitespace-nowrap px-4 py-3 font-mono text-secondary">
                              {formatBytes(row.packet_len)}
                            </td>
                            <td className="whitespace-nowrap px-4 py-3 text-right">
                              {canOneClickAllow ? (
                                <button
                                  type="button"
                                  onClick={() => openAllowFromDrop(row)}
                                  className="inline-flex items-center gap-1 rounded-lg border border-sky-500/30 bg-sky-500/10 px-2.5 py-1 text-[11px] font-medium text-sky-600 transition hover:bg-sky-500/20 dark:text-sky-300"
                                >
                                  <ShieldCheck className="h-3 w-3" />
                                  Allow Rule
                                </button>
                              ) : (
                                <span className="text-[11px] text-muted" title={row.reason}>
                                  {row.in_iface || "wg0"} -&gt; {row.out_iface || "wg0"}
                                </span>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>

                {dropsTotal > 50 && (
                  <div className="flex items-center justify-between border-t border-subtle px-4 py-3 text-xs text-secondary">
                    <span>
                      Showing {dropOffset + 1}–{Math.min(dropOffset + drops.length, dropsTotal)} of{" "}
                      {dropsTotal}
                    </span>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        disabled={dropOffset === 0}
                        onClick={() => setDropOffset((prev) => Math.max(0, prev - 50))}
                        className="rounded-lg border border-strong bg-surface-subtle px-2.5 py-1 text-primary transition hover:bg-surface-hover disabled:opacity-40"
                      >
                        Previous
                      </button>
                      <button
                        type="button"
                        disabled={dropOffset + drops.length >= dropsTotal}
                        onClick={() => setDropOffset((prev) => prev + 50)}
                        className="rounded-lg border border-strong bg-surface-subtle px-2.5 py-1 text-primary transition hover:bg-surface-hover disabled:opacity-40"
                      >
                        Next
                      </button>
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      )}

      {/* Modals */}
      {createDraft && (
        <CreateAclModal
          peers={peers}
          groups={groups}
          initialDraft={createDraft}
          onClose={() => setCreateDraft(null)}
          onCreated={async () => {
            setCreateDraft(null);
            setBannerMsg("ACL whitelist rule created and synced.");
            await loadCore();
          }}
        />
      )}

      {editingRule && (
        <EditAclModal
          rule={editingRule}
          onClose={() => setEditingRule(null)}
          onUpdated={async () => {
            setEditingRule(null);
            await loadCore();
          }}
        />
      )}

      {deletingRule && (
        <DeleteAclModal
          rule={deletingRule}
          onClose={() => setDeletingRule(null)}
          onDeleted={async () => {
            setDeletingRule(null);
            await loadCore();
          }}
        />
      )}

      {groupModalState && (
        <GroupModal
          peers={peers}
          initialGroup={groupModalState.mode === "edit" ? groupModalState.group : null}
          onClose={() => setGroupModalState(null)}
          onSaved={async () => {
            setGroupModalState(null);
            await loadCore();
          }}
        />
      )}

      {deletingGroup && (
        <DeleteGroupModal
          group={deletingGroup}
          onClose={() => setDeletingGroup(null)}
          onDeleted={async () => {
            setDeletingGroup(null);
            await loadCore();
          }}
        />
      )}
    </div>
  );
}

interface CreateAclModalProps {
  peers: PeerWithRuntime[];
  groups: PeerGroupView[];
  initialDraft: AclDraft;
  onClose: () => void;
  onCreated: () => Promise<void>;
}

function CreateAclModal({ peers, groups, initialDraft, onClose, onCreated }: CreateAclModalProps) {
  const [srcType, setSrcType] = useState<AclEndpointType>(initialDraft.srcType);
  const [srcId, setSrcId] = useState(initialDraft.srcId);
  const [dstType, setDstType] = useState<AclEndpointType>(initialDraft.dstType);
  const [dstId, setDstId] = useState(initialDraft.dstId);
  const [proto, setProto] = useState<AclProtocol>(initialDraft.proto);
  const [dstPort, setDstPort] = useState(initialDraft.dstPort);
  const [bidirectional, setBidirectional] = useState(initialDraft.bidirectional);
  const [remark, setRemark] = useState(initialDraft.remark);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const peerOptions = useMemo<SelectOption[]>(
    () =>
      peers.map((p) => ({
        value: p.id,
        label: p.alias,
        sublabel:
          p.routed_subnets.length > 0
            ? `${p.tunnel_ip} · +${p.routed_subnets.length} subnet(s)`
            : p.tunnel_ip,
        badge: p.enabled ? undefined : "Disabled",
      })),
    [peers],
  );

  const groupOptions = useMemo<SelectOption[]>(
    () =>
      groups.map((g) => ({
        value: g.id,
        label: g.name,
        sublabel: `${g.member_count} ${g.member_count === 1 ? "member" : "members"}`,
      })),
    [groups],
  );

  const switchSrcType = (nextType: AclEndpointType) => {
    setSrcType(nextType);
    if (nextType === "peer") {
      setSrcId(peers[0]?.id ?? "");
    } else {
      setSrcId(groups[0]?.id ?? "");
    }
  };

  const switchDstType = (nextType: AclEndpointType) => {
    setDstType(nextType);
    if (nextType === "peer") {
      setDstId(peers[1]?.id ?? peers[0]?.id ?? "");
    } else {
      setDstId(groups[0]?.id ?? "");
    }
  };

  const supportsPort = proto === "tcp" || proto === "udp";

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!srcId || !dstId) {
      setError("Please select both a source and destination endpoint.");
      return;
    }
    if (srcType === "peer" && dstType === "peer" && srcId === dstId) {
      setError(
        "Source and destination peers must be different. Use a Group to allow intra-group traffic.",
      );
      return;
    }

    let parsedPort: number | null = null;
    if (supportsPort && dstPort.trim()) {
      const n = Number(dstPort.trim());
      if (!Number.isInteger(n) || n < 1 || n > 65535) {
        setError("Destination port must be an integer between 1 and 65535.");
        return;
      }
      parsedPort = n;
    }

    setSubmitting(true);
    try {
      await api.createAcl({
        src_type: srcType,
        src_id: srcId,
        dst_type: dstType,
        dst_id: dstId,
        proto,
        dst_port: supportsPort ? parsedPort : null,
        bidirectional,
        remark: remark.trim(),
      });
      await onCreated();
    } catch (err) {
      setError(
        err instanceof ApiError || err instanceof Error ? err.message : "Failed to create ACL rule",
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-xs">
      <div className="w-full max-w-xl rounded-2xl border border-subtle bg-surface p-6 shadow-xl">
        <div className="flex items-center justify-between border-b border-subtle pb-3">
          <h3 className="text-base font-semibold text-primary">Create ACL Whitelist Rule</h3>
          <button type="button" onClick={onClose} className="text-muted hover:text-primary">
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-4 space-y-4">
          {/* Source Selector */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <label className="text-xs font-medium text-secondary">Source Endpoint</label>
              <div className="inline-flex rounded-lg border border-subtle bg-surface-subtle p-0.5 text-[11px]">
                <button
                  type="button"
                  onClick={() => switchSrcType("peer")}
                  className={`rounded-md px-2.5 py-0.5 font-medium transition ${
                    srcType === "peer"
                      ? "bg-surface text-primary shadow-xs"
                      : "text-secondary hover:text-primary"
                  }`}
                >
                  Peer
                </button>
                <button
                  type="button"
                  onClick={() => switchSrcType("group")}
                  className={`rounded-md px-2.5 py-0.5 font-medium transition ${
                    srcType === "group"
                      ? "bg-surface text-primary shadow-xs"
                      : "text-secondary hover:text-primary"
                  }`}
                >
                  Group
                </button>
              </div>
            </div>

            <SelectDropdown
              value={srcId}
              options={srcType === "peer" ? peerOptions : groupOptions}
              onChange={setSrcId}
              placeholder={srcType === "peer" ? "Select source peer..." : "Select source group..."}
              emptyText={srcType === "peer" ? "No peers available" : "No groups created yet"}
            />
          </div>

          {/* Destination Selector */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <label className="text-xs font-medium text-secondary">Destination Endpoint</label>
              <div className="inline-flex rounded-lg border border-subtle bg-surface-subtle p-0.5 text-[11px]">
                <button
                  type="button"
                  onClick={() => switchDstType("peer")}
                  className={`rounded-md px-2.5 py-0.5 font-medium transition ${
                    dstType === "peer"
                      ? "bg-surface text-primary shadow-xs"
                      : "text-secondary hover:text-primary"
                  }`}
                >
                  Peer
                </button>
                <button
                  type="button"
                  onClick={() => switchDstType("group")}
                  className={`rounded-md px-2.5 py-0.5 font-medium transition ${
                    dstType === "group"
                      ? "bg-surface text-primary shadow-xs"
                      : "text-secondary hover:text-primary"
                  }`}
                >
                  Group
                </button>
              </div>
            </div>

            <SelectDropdown
              value={dstId}
              options={dstType === "peer" ? peerOptions : groupOptions}
              onChange={setDstId}
              placeholder={
                dstType === "peer" ? "Select destination peer..." : "Select destination group..."
              }
              emptyText={dstType === "peer" ? "No peers available" : "No groups created yet"}
            />
          </div>

          {/* Protocol & Port */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-secondary">Protocol</label>
              <SelectDropdown
                value={proto}
                options={PROTOCOL_OPTIONS}
                onChange={(v) => {
                  const next = v as AclProtocol;
                  setProto(next);
                  if (next !== "tcp" && next !== "udp") {
                    setDstPort("");
                  }
                }}
              />
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-secondary">
                Destination Port {supportsPort ? "(optional)" : "(N/A)"}
              </label>
              <input
                type="number"
                min={1}
                max={65535}
                disabled={!supportsPort}
                value={dstPort}
                onChange={(e) => setDstPort(e.target.value)}
                placeholder={supportsPort ? "Leave empty for all ports" : "Not applicable"}
                className="w-full rounded-lg border border-strong bg-input px-3 py-2 text-xs text-primary placeholder-muted focus:border-sky-500 focus:outline-none disabled:opacity-50"
              />
            </div>
          </div>

          {/* Quick port presets */}
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] text-muted">Presets:</span>
            {PORT_PRESETS.map((preset) => (
              <button
                key={preset.port}
                type="button"
                onClick={() => {
                  setProto(preset.proto);
                  setDstPort(preset.port);
                }}
                className="rounded-md border border-subtle bg-surface-subtle px-2 py-0.5 text-[11px] text-secondary transition hover:bg-surface-hover hover:text-primary"
              >
                {preset.label}
              </button>
            ))}
          </div>

          <label className="flex items-center gap-2.5 rounded-lg border border-subtle bg-surface-subtle p-3 text-xs text-primary">
            <input
              type="checkbox"
              checked={bidirectional}
              onChange={(e) => setBidirectional(e.target.checked)}
              className="h-4 w-4 rounded border-strong accent-sky-500"
            />
            <span>
              <strong>Bidirectional rule</strong> — allow return / reverse-initiated traffic in both
              directions
            </span>
          </label>

          <div>
            <label className="mb-1.5 block text-xs font-medium text-secondary">
              Remark (optional)
            </label>
            <input
              type="text"
              value={remark}
              onChange={(e) => setRemark(e.target.value)}
              placeholder="e.g., Allow engineers to access prod database subnet"
              className="w-full rounded-lg border border-strong bg-input px-3 py-2 text-xs text-primary placeholder-muted focus:border-sky-500 focus:outline-none"
            />
          </div>

          {error && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-300">
              {error}
            </div>
          )}

          <div className="flex justify-end gap-2 border-t border-subtle pt-4">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-strong bg-surface-subtle px-4 py-2 text-xs font-medium text-primary hover:bg-surface-hover"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="rounded-lg bg-sky-500 px-4 py-2 text-xs font-medium text-white transition hover:bg-sky-400 disabled:opacity-50"
            >
              {submitting ? "Creating..." : "Create Rule"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

interface EditAclModalProps {
  rule: PeerAclView;
  onClose: () => void;
  onUpdated: () => Promise<void>;
}

function EditAclModal({ rule, onClose, onUpdated }: EditAclModalProps) {
  const [proto, setProto] = useState<AclProtocol>(rule.proto);
  const [dstPort, setDstPort] = useState(rule.dst_port !== null ? String(rule.dst_port) : "");
  const [bidirectional, setBidirectional] = useState(rule.bidirectional);
  const [enabled, setEnabled] = useState(rule.enabled);
  const [remark, setRemark] = useState(rule.remark);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const supportsPort = proto === "tcp" || proto === "udp";

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    let parsedPort: number | null = null;
    if (supportsPort && dstPort.trim()) {
      const n = Number(dstPort.trim());
      if (!Number.isInteger(n) || n < 1 || n > 65535) {
        setError("Destination port must be an integer between 1 and 65535.");
        return;
      }
      parsedPort = n;
    }

    setSubmitting(true);
    try {
      await api.updateAcl(rule.id, {
        proto,
        dst_port: supportsPort ? parsedPort : null,
        bidirectional,
        enabled,
        remark: remark.trim(),
      });
      await onUpdated();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update rule");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-xs">
      <div className="w-full max-w-md rounded-2xl border border-subtle bg-surface p-6 shadow-xl">
        <div className="flex items-center justify-between border-b border-subtle pb-3">
          <h3 className="text-base font-semibold text-primary">Edit ACL Rule</h3>
          <button type="button" onClick={onClose} className="text-muted hover:text-primary">
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-4 space-y-4">
          <div className="rounded-lg border border-subtle bg-surface-subtle p-3 text-xs text-primary">
            <span className="font-semibold">{rule.src_label}</span>{" "}
            <span className="text-muted">{bidirectional ? "<->" : "->"}</span>{" "}
            <span className="font-semibold">{rule.dst_label}</span>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-secondary">Protocol</label>
              <SelectDropdown
                value={proto}
                options={PROTOCOL_OPTIONS}
                onChange={(v) => {
                  const next = v as AclProtocol;
                  setProto(next);
                  if (next !== "tcp" && next !== "udp") {
                    setDstPort("");
                  }
                }}
              />
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-secondary">
                Destination Port
              </label>
              <input
                type="number"
                min={1}
                max={65535}
                disabled={!supportsPort}
                value={dstPort}
                onChange={(e) => setDstPort(e.target.value)}
                placeholder={supportsPort ? "All ports" : "N/A"}
                className="w-full rounded-lg border border-strong bg-input px-3 py-2 text-xs text-primary placeholder-muted focus:border-sky-500 focus:outline-none disabled:opacity-50"
              />
            </div>
          </div>

          <label className="flex items-center gap-2 text-xs text-primary">
            <input
              type="checkbox"
              checked={bidirectional}
              onChange={(e) => setBidirectional(e.target.checked)}
              className="h-4 w-4 rounded border-strong accent-sky-500"
            />
            <span>Bidirectional traffic allowed</span>
          </label>

          <label className="flex items-center gap-2 text-xs text-primary">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
              className="h-4 w-4 rounded border-strong accent-sky-500"
            />
            <span>Rule enabled</span>
          </label>

          <div>
            <label className="mb-1.5 block text-xs font-medium text-secondary">Remark</label>
            <input
              type="text"
              value={remark}
              onChange={(e) => setRemark(e.target.value)}
              className="w-full rounded-lg border border-strong bg-input px-3 py-2 text-xs text-primary placeholder-muted focus:border-sky-500 focus:outline-none"
            />
          </div>

          {error && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-300">
              {error}
            </div>
          )}

          <div className="flex justify-end gap-2 border-t border-subtle pt-4">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-strong bg-surface-subtle px-4 py-2 text-xs font-medium text-primary hover:bg-surface-hover"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="rounded-lg bg-sky-500 px-4 py-2 text-xs font-medium text-white hover:bg-sky-400 disabled:opacity-50"
            >
              {submitting ? "Saving..." : "Save Changes"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

interface DeleteAclModalProps {
  rule: PeerAclView;
  onClose: () => void;
  onDeleted: () => Promise<void>;
}

function DeleteAclModal({ rule, onClose, onDeleted }: DeleteAclModalProps) {
  const [deleting, setDeleting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleConfirm = async () => {
    setDeleting(true);
    setError(null);
    try {
      await api.deleteAcl(rule.id);
      await onDeleted();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete rule");
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-xs">
      <div className="w-full max-w-md rounded-2xl border border-subtle bg-surface p-6 shadow-xl">
        <h3 className="text-base font-semibold text-primary">Delete ACL Rule</h3>
        <p className="mt-2 text-xs text-secondary">
          Remove whitelist rule{" "}
          <strong className="text-primary">
            {rule.src_label} {rule.bidirectional ? "<->" : "->"} {rule.dst_label}
          </strong>{" "}
          ({formatRuleProtoBadge(rule.proto, rule.dst_port)})? nftables rules will be re-synced
          immediately.
        </p>

        {error && (
          <div className="mt-3 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-300">
            {error}
          </div>
        )}

        <div className="mt-5 flex justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-strong bg-surface-subtle px-4 py-2 text-xs font-medium text-primary hover:bg-surface-hover"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={deleting}
            onClick={() => void handleConfirm()}
            className="rounded-lg bg-rose-500 px-4 py-2 text-xs font-medium text-white hover:bg-rose-400 disabled:opacity-50"
          >
            {deleting ? "Deleting..." : "Delete Rule"}
          </button>
        </div>
      </div>
    </div>
  );
}

interface GroupModalProps {
  peers: PeerWithRuntime[];
  initialGroup: PeerGroupView | null;
  onClose: () => void;
  onSaved: () => Promise<void>;
}

function GroupModal({ peers, initialGroup, onClose, onSaved }: GroupModalProps) {
  const [name, setName] = useState(initialGroup?.name ?? "");
  const [description, setDescription] = useState(initialGroup?.description ?? "");
  const [selectedIds, setSelectedIds] = useState<string[]>(
    initialGroup ? initialGroup.members.map((m) => m.peer_id) : [],
  );
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const togglePeer = (peerId: string) => {
    setSelectedIds((prev) =>
      prev.includes(peerId) ? prev.filter((id) => id !== peerId) : [...prev, peerId],
    );
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!name.trim()) {
      setError("Group name is required.");
      return;
    }

    setSubmitting(true);
    try {
      if (initialGroup) {
        await api.updateGroup(initialGroup.id, {
          name: name.trim(),
          description: description.trim(),
          member_peer_ids: selectedIds,
        });
      } else {
        await api.createGroup({
          name: name.trim(),
          description: description.trim(),
          member_peer_ids: selectedIds,
        });
      }
      await onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save peer group");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-xs">
      <div className="w-full max-w-lg rounded-2xl border border-subtle bg-surface p-6 shadow-xl">
        <div className="flex items-center justify-between border-b border-subtle pb-3">
          <h3 className="text-base font-semibold text-primary">
            {initialGroup ? "Edit Peer Group" : "Create Peer Group"}
          </h3>
          <button type="button" onClick={onClose} className="text-muted hover:text-primary">
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-4 space-y-4">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-secondary">Group Name</label>
            <input
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g., engineering"
              className="w-full rounded-lg border border-strong bg-input px-3 py-2 text-xs text-primary placeholder-muted focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="mb-1.5 block text-xs font-medium text-secondary">
              Description (optional)
            </label>
            <input
              type="text"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="e.g., Developer laptops accessing staging subnets"
              className="w-full rounded-lg border border-strong bg-input px-3 py-2 text-xs text-primary placeholder-muted focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div>
            <div className="mb-1.5 flex items-center justify-between">
              <label className="text-xs font-medium text-secondary">
                Member Peers ({selectedIds.length} selected)
              </label>
              {peers.length > 0 && (
                <div className="flex gap-2 text-[11px]">
                  <button
                    type="button"
                    onClick={() => setSelectedIds(peers.map((p) => p.id))}
                    className="text-sky-500 hover:underline"
                  >
                    Select all
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedIds([])}
                    className="text-muted hover:text-primary"
                  >
                    Clear
                  </button>
                </div>
              )}
            </div>

            <div className="max-h-52 space-y-1.5 overflow-y-auto rounded-lg border border-subtle bg-surface-subtle p-2.5">
              {peers.length === 0 ? (
                <p className="py-4 text-center text-xs text-muted">No peers available yet.</p>
              ) : (
                peers.map((peer) => {
                  const selected = selectedIds.includes(peer.id);
                  return (
                    <button
                      key={peer.id}
                      type="button"
                      onClick={() => togglePeer(peer.id)}
                      className={`flex w-full items-center justify-between rounded-lg border px-3 py-2 text-left text-xs transition ${
                        selected
                          ? "border-sky-500/40 bg-sky-500/10 text-primary"
                          : "border-subtle bg-surface text-secondary hover:bg-surface-hover"
                      }`}
                    >
                      <div className="min-w-0">
                        <span className="font-medium text-primary">{peer.alias}</span>
                        <span className="ml-2 font-mono text-[11px] text-muted">
                          {peer.tunnel_ip}
                        </span>
                      </div>
                      <span
                        className={`flex h-4 w-4 items-center justify-center rounded border ${
                          selected
                            ? "border-sky-500 bg-sky-500 text-white"
                            : "border-strong bg-surface-subtle"
                        }`}
                      >
                        {selected && <Check className="h-3 w-3" />}
                      </span>
                    </button>
                  );
                })
              )}
            </div>
          </div>

          {error && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-300">
              {error}
            </div>
          )}

          <div className="flex justify-end gap-2 border-t border-subtle pt-4">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-strong bg-surface-subtle px-4 py-2 text-xs font-medium text-primary hover:bg-surface-hover"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="rounded-lg bg-sky-500 px-4 py-2 text-xs font-medium text-white hover:bg-sky-400 disabled:opacity-50"
            >
              {submitting ? "Saving..." : initialGroup ? "Save Group" : "Create Group"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

interface DeleteGroupModalProps {
  group: PeerGroupView;
  onClose: () => void;
  onDeleted: () => Promise<void>;
}

function DeleteGroupModal({ group, onClose, onDeleted }: DeleteGroupModalProps) {
  const [deleting, setDeleting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleConfirm = async () => {
    setDeleting(true);
    setError(null);
    try {
      await api.deleteGroup(group.id);
      await onDeleted();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete group");
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-xs">
      <div className="w-full max-w-md rounded-2xl border border-subtle bg-surface p-6 shadow-xl">
        <h3 className="text-base font-semibold text-primary">Delete Peer Group</h3>
        <p className="mt-2 text-xs text-secondary">
          Delete group <strong className="text-primary">{group.name}</strong>? Any ACL whitelist
          rules referencing this group will also be removed, and firewall rules will re-sync.
        </p>

        {error && (
          <div className="mt-3 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-300">
            {error}
          </div>
        )}

        <div className="mt-5 flex justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-strong bg-surface-subtle px-4 py-2 text-xs font-medium text-primary hover:bg-surface-hover"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={deleting}
            onClick={() => void handleConfirm()}
            className="rounded-lg bg-rose-500 px-4 py-2 text-xs font-medium text-white hover:bg-rose-400 disabled:opacity-50"
          >
            {deleting ? "Deleting..." : "Delete Group"}
          </button>
        </div>
      </div>
    </div>
  );
}
