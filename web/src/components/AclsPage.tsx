import {
  AlertTriangle,
  ArrowLeftRight,
  ArrowRight,
  CheckCircle2,
  Edit3,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Trash2,
  X,
} from "lucide-react";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { ApiError, api } from "../api/client.ts";
import type {
  AclProtocol,
  PeerAclListResponse,
  PeerAclView,
  PeerWithRuntime,
} from "../api/types.ts";
import { SelectDropdown, type SelectOption } from "./SelectDropdown.tsx";

const ACL_PROTO_OPTIONS: SelectOption[] = [
  { value: "any", label: "Any", sublabel: "All protocols" },
  { value: "tcp", label: "TCP", sublabel: "L4 TCP" },
  { value: "udp", label: "UDP", sublabel: "L4 UDP" },
  { value: "icmp", label: "ICMP", sublabel: "Ping / Control" },
];

const PORT_PRESETS: { port: number; label: string }[] = [
  { port: 22, label: "22 SSH" },
  { port: 80, label: "80 HTTP" },
  { port: 443, label: "443 HTTPS" },
  { port: 3306, label: "3306 MySQL" },
  { port: 5432, label: "5432 PG" },
];

function formatAclProtoPort(proto: AclProtocol, dstPort: number | null): string {
  const upper = proto.toUpperCase();
  if (proto === "tcp" || proto === "udp") {
    return dstPort !== null ? `${upper}:${dstPort}` : `${upper}:*`;
  }
  return upper;
}

function aclProtoBadgeClass(proto: AclProtocol): string {
  if (proto === "tcp") {
    return "border-sky-500/25 bg-sky-500/10 text-sky-700 dark:text-sky-300";
  }
  if (proto === "udp") {
    return "border-indigo-500/25 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300";
  }
  if (proto === "icmp") {
    return "border-amber-500/25 bg-amber-500/10 text-amber-700 dark:text-amber-300";
  }
  return "border-subtle bg-surface-subtle text-secondary";
}

function parseDstPort(
  proto: AclProtocol,
  rawPort: string,
): { valid: boolean; value: number | null; error?: string } {
  if (proto !== "tcp" && proto !== "udp") {
    return { valid: true, value: null };
  }
  const trimmed = rawPort.trim();
  if (!trimmed) {
    return { valid: true, value: null };
  }
  if (!/^\d+$/.test(trimmed)) {
    return { valid: false, value: null, error: "Destination port must be an integer (1–65535)." };
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (parsed < 1 || parsed > 65535) {
    return { valid: false, value: null, error: "Destination port must be between 1 and 65535." };
  }
  return { valid: true, value: parsed };
}

interface AclsPageProps {
  onNavigateToInterface: () => void;
}

export function AclsPage({ onNavigateToInterface }: AclsPageProps) {
  const [aclData, setAclData] = useState<PeerAclListResponse | null>(null);
  const [peers, setPeers] = useState<PeerWithRuntime[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [togglingId, setTogglingId] = useState<string | null>(null);

  const [createOpen, setCreateOpen] = useState(false);
  const [editingAcl, setEditingAcl] = useState<PeerAclView | null>(null);
  const [deletingAcl, setDeletingAcl] = useState<PeerAclView | null>(null);

  const loadData = useCallback(async (isManual = false) => {
    if (isManual) {
      setRefreshing(true);
    }
    try {
      const [aclsRes, peersRes] = await Promise.all([api.listAcls(), api.listPeers("", "all")]);
      setAclData(aclsRes);
      setPeers(peersRes.items);
      setError(null);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.message} (${err.code})`);
      } else {
        setError("Failed to load peer-to-peer ACL rules.");
      }
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void loadData(false);
  }, [loadData]);

  async function handleToggleEnabled(acl: PeerAclView) {
    setTogglingId(acl.id);
    setError(null);
    try {
      const updated = await api.updateAcl(acl.id, { enabled: !acl.enabled });
      setAclData((prev) =>
        prev
          ? {
              ...prev,
              items: prev.items.map((item) => (item.id === updated.id ? updated : item)),
            }
          : prev,
      );
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.message} (${err.code})`);
      } else {
        setError("Failed to toggle ACL rule.");
      }
    } finally {
      setTogglingId(null);
    }
  }

  const items = aclData?.items ?? [];
  const hasEnabledRules = items.some((rule) => rule.enabled);
  const showIpForwardWarning = aclData !== null && !aclData.ip_forward_enabled && hasEnabledRules;
  const showIsolationOffWarning = aclData !== null && !aclData.nft_isolate_clients;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-primary">Access Control</h1>
          <p className="mt-0.5 text-[13px] text-secondary">
            Peer-to-peer whitelist rules enforced via nftables{" "}
            <span className="font-mono text-primary">allowed_peer_pairs</span> and L4 port sets.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={() => void loadData(true)}
            disabled={refreshing}
            className="inline-flex items-center gap-1.5 rounded-lg border border-subtle bg-surface px-3 py-2 text-xs font-medium text-secondary shadow-xs transition hover:border-strong hover:bg-surface-hover hover:text-primary disabled:opacity-50 dark:shadow-none"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
            Refresh
          </button>

          <button
            type="button"
            onClick={() => setCreateOpen(true)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white shadow-xs transition hover:bg-emerald-500"
          >
            <Plus className="h-4 w-4" />
            Add ACL Rule
          </button>
        </div>
      </div>

      {/* Status Header */}
      {aclData && (
        <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-subtle bg-surface px-5 py-4 shadow-xs dark:shadow-none">
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-2">
              <span className="text-xs font-medium text-secondary">nftables Client Isolation:</span>
              {aclData.nft_isolate_clients ? (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-semibold text-emerald-700 dark:text-emerald-300">
                  <ShieldCheck className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                  Enabled
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/25 bg-amber-500/10 px-2.5 py-0.5 text-xs font-semibold text-amber-700 dark:text-amber-300">
                  <ShieldOff className="h-3.5 w-3.5 text-amber-600 dark:text-amber-400" />
                  Disabled
                </span>
              )}
            </div>

            <span className="inline-flex items-center gap-1.5 rounded-full border border-subtle bg-surface-subtle px-2.5 py-0.5 font-mono text-[11px] font-medium text-secondary">
              nft_active: {aclData.nft_active ? "true" : "false"}
            </span>

            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-medium ${
                aclData.ip_forward_enabled
                  ? "border-subtle bg-surface-subtle text-secondary"
                  : "border-amber-500/25 bg-amber-500/10 text-amber-700 dark:text-amber-300"
              }`}
            >
              ip_forward: {aclData.ip_forward_enabled ? "1" : "0"}
            </span>
          </div>

          <span className="font-mono text-xs text-secondary">
            {items.length} {items.length === 1 ? "rule" : "rules"} (
            {items.filter((r) => r.active_in_firewall).length} active)
          </span>
        </div>
      )}

      {/* Warning Banners */}
      {showIpForwardWarning && (
        <div className="flex items-start gap-3 rounded-xl border border-amber-500/35 bg-amber-500/10 p-4 text-xs text-amber-800 dark:text-amber-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
          <div>
            <p className="font-semibold text-amber-900 dark:text-amber-100">
              IPv4 forwarding is disabled on the host (
              <span className="font-mono">ip_forward=0</span>)
            </p>
            <p className="mt-1 opacity-90">
              Enabled ACL rules exist, but Linux will drop forwarded packets between WireGuard peers
              until <span className="font-mono font-semibold">net.ipv4.ip_forward=1</span> is
              enabled on the server.
            </p>
          </div>
        </div>
      )}

      {showIsolationOffWarning && (
        <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-xs text-amber-800 dark:text-amber-200">
          <div className="flex items-start gap-3">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
            <div>
              <p className="font-semibold text-amber-900 dark:text-amber-100">
                Default client isolation is currently Disabled
              </p>
              <p className="mt-1 opacity-90">
                Peers can already reach each other directly because{" "}
                <span className="font-mono">nft_isolate_clients</span> is off. Enable client
                isolation on the Interface page to enforce this whitelist.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onNavigateToInterface}
            className="inline-flex items-center gap-1.5 rounded-lg border border-subtle bg-surface px-3 py-1.5 text-xs font-semibold text-primary transition hover:border-strong hover:bg-surface-hover"
          >
            Interface Settings
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {error && (
        <div className="flex items-center gap-2.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-700 dark:text-rose-200">
          <AlertTriangle className="h-4 w-4 shrink-0 text-rose-500 dark:text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {/* ACL Table */}
      <div className="overflow-hidden rounded-xl border border-subtle bg-surface shadow-xs dark:shadow-none">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-subtle px-5 py-3.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-primary">
            <ShieldCheck className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
            <span>Peer Whitelist Rules</span>
          </div>
          <span className="text-[11px] text-muted">
            Rules only enforce when isolation is enabled &amp; both peers are enabled
          </span>
        </div>

        {loading ? (
          <div className="flex h-48 items-center justify-center text-xs text-secondary">
            Loading access control rules...
          </div>
        ) : items.length === 0 ? (
          <div className="px-5 py-12 text-center">
            <p className="text-sm font-medium text-primary">No peer ACL rules configured</p>
            <p className="mt-1 text-xs text-muted">
              When client isolation is active, peers are blocked from talking to each other unless
              explicitly whitelisted here.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-subtle bg-surface-subtle text-[11px] uppercase tracking-wider text-muted">
                  <th className="px-4 py-3 font-medium">Source ↔/→ Destination</th>
                  <th className="px-4 py-3 font-medium">Protocol / Port</th>
                  <th className="px-4 py-3 font-medium">Direction</th>
                  <th className="px-4 py-3 font-medium">Firewall Status</th>
                  <th className="px-4 py-3 font-medium">Enabled</th>
                  <th className="px-4 py-3 font-medium">Remark</th>
                  <th className="px-4 py-3 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-subtle">
                {items.map((acl) => (
                  <tr key={acl.id} className="transition hover:bg-surface-hover">
                    <td className="px-4 py-3.5">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <div>
                          <div className="font-semibold text-primary">{acl.src_alias}</div>
                          <div className="font-mono text-[11px] text-secondary">
                            {acl.src_tunnel_ip}
                          </div>
                        </div>

                        <span
                          title={acl.bidirectional ? "Bidirectional" : "One-way"}
                          className="inline-flex h-6 w-6 items-center justify-center rounded-full border border-subtle bg-surface-subtle text-secondary"
                        >
                          {acl.bidirectional ? (
                            <ArrowLeftRight className="h-3.5 w-3.5" />
                          ) : (
                            <ArrowRight className="h-3.5 w-3.5" />
                          )}
                        </span>

                        <div>
                          <div className="font-semibold text-primary">{acl.dst_alias}</div>
                          <div className="font-mono text-[11px] text-secondary">
                            {acl.dst_tunnel_ip}
                          </div>
                        </div>
                      </div>
                    </td>

                    <td className="whitespace-nowrap px-4 py-3.5">
                      <span
                        className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[11px] font-medium ${aclProtoBadgeClass(acl.proto)}`}
                      >
                        {formatAclProtoPort(acl.proto, acl.dst_port)}
                      </span>
                    </td>

                    <td className="whitespace-nowrap px-4 py-3.5">
                      <span className="inline-flex items-center gap-1 rounded-full border border-subtle bg-surface-subtle px-2.5 py-0.5 text-[11px] font-medium text-secondary">
                        {acl.bidirectional ? (
                          <>
                            <ArrowLeftRight className="h-3 w-3" />
                            Bidirectional
                          </>
                        ) : (
                          <>
                            <ArrowRight className="h-3 w-3" />
                            One-way
                          </>
                        )}
                      </span>
                    </td>

                    <td className="whitespace-nowrap px-4 py-3.5">
                      {acl.active_in_firewall ? (
                        <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
                          <CheckCircle2 className="h-3 w-3 text-emerald-600 dark:text-emerald-400" />
                          Active in nftables
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 rounded-full border border-subtle bg-surface-subtle px-2.5 py-0.5 text-[11px] font-medium text-muted">
                          Inactive
                        </span>
                      )}
                    </td>

                    <td className="whitespace-nowrap px-4 py-3.5">
                      <button
                        type="button"
                        role="switch"
                        aria-checked={acl.enabled}
                        aria-label={`Toggle ACL ${acl.src_alias} to ${acl.dst_alias}`}
                        disabled={togglingId === acl.id}
                        onClick={() => void handleToggleEnabled(acl)}
                        className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors disabled:opacity-50 ${
                          acl.enabled ? "bg-emerald-600" : "bg-strong"
                        }`}
                      >
                        <span
                          className={`pointer-events-none inline-block h-4 w-4 transform rounded-full bg-white shadow transition ${
                            acl.enabled ? "translate-x-4" : "translate-x-0"
                          }`}
                        />
                      </button>
                    </td>

                    <td className="max-w-[220px] truncate px-4 py-3.5 text-secondary">
                      <span title={acl.remark}>{acl.remark || "—"}</span>
                    </td>

                    <td className="whitespace-nowrap px-4 py-3.5 text-right">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => setEditingAcl(acl)}
                          title="Edit ACL rule"
                          className="inline-flex items-center gap-1 rounded-lg border border-subtle bg-surface px-2.5 py-1 text-[11px] font-medium text-secondary transition hover:border-strong hover:bg-surface-hover hover:text-primary"
                        >
                          <Edit3 className="h-3 w-3" />
                          Edit
                        </button>
                        <button
                          type="button"
                          onClick={() => setDeletingAcl(acl)}
                          title="Delete ACL rule"
                          aria-label={`Delete ACL ${acl.src_alias} to ${acl.dst_alias}`}
                          className="inline-flex items-center gap-1 rounded-lg border border-subtle bg-surface px-2.5 py-1 text-[11px] font-medium text-muted transition hover:border-rose-500/40 hover:bg-rose-500/10 hover:text-rose-600 dark:hover:text-rose-400"
                        >
                          <Trash2 className="h-3 w-3" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {createOpen && (
        <CreateAclModal
          peers={peers}
          onClose={() => setCreateOpen(false)}
          onCreated={() => {
            setCreateOpen(false);
            void loadData(false);
          }}
        />
      )}

      {editingAcl && (
        <EditAclModal
          acl={editingAcl}
          onClose={() => setEditingAcl(null)}
          onUpdated={(updated) => {
            setEditingAcl(null);
            setAclData((prev) =>
              prev
                ? {
                    ...prev,
                    items: prev.items.map((item) => (item.id === updated.id ? updated : item)),
                  }
                : prev,
            );
          }}
        />
      )}

      {deletingAcl && (
        <DeleteAclModal
          acl={deletingAcl}
          onClose={() => setDeletingAcl(null)}
          onDeleted={(deletedId) => {
            setDeletingAcl(null);
            setAclData((prev) =>
              prev
                ? {
                    ...prev,
                    items: prev.items.filter((item) => item.id !== deletedId),
                  }
                : prev,
            );
          }}
        />
      )}
    </div>
  );
}

function CreateAclModal({
  peers,
  onClose,
  onCreated,
}: {
  peers: PeerWithRuntime[];
  onClose: () => void;
  onCreated: () => void;
}) {
  const [srcPeerId, setSrcPeerId] = useState(peers[0]?.id ?? "");
  const [dstPeerId, setDstPeerId] = useState(peers[1]?.id ?? "");
  const [proto, setProto] = useState<AclProtocol>("any");
  const [dstPort, setDstPort] = useState("");
  const [bidirectional, setBidirectional] = useState(true);
  const [bidirectionalTouched, setBidirectionalTouched] = useState(false);
  const [remark, setRemark] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const srcOptions: SelectOption[] = peers.map((peer) => ({
    value: peer.id,
    label: peer.alias,
    sublabel: peer.tunnel_ip,
    badge: !peer.enabled ? "Disabled" : undefined,
  }));

  const dstOptions: SelectOption[] = peers.map((peer) => ({
    value: peer.id,
    label: peer.alias,
    sublabel: peer.tunnel_ip,
    badge: peer.id === srcPeerId ? "Source" : !peer.enabled ? "Disabled" : undefined,
    disabled: peer.id === srcPeerId,
  }));

  function handleSrcChange(nextSrcId: string) {
    setSrcPeerId(nextSrcId);
    if (nextSrcId === dstPeerId) {
      const alt = peers.find((p) => p.id !== nextSrcId);
      setDstPeerId(alt?.id ?? "");
    }
  }

  function handleProtoChange(nextValue: string) {
    const nextProto = nextValue as AclProtocol;
    setProto(nextProto);
    if (nextProto !== "tcp" && nextProto !== "udp") {
      setDstPort("");
    }
  }

  function handlePortChange(nextPort: string) {
    setDstPort(nextPort);
    if (nextPort.trim() && !bidirectionalTouched) {
      setBidirectional(false);
    }
  }

  function handlePresetClick(port: number) {
    setDstPort(String(port));
    if (!bidirectionalTouched) {
      setBidirectional(false);
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);

    if (!srcPeerId || !dstPeerId) {
      setError("Please select both a source peer and a destination peer.");
      return;
    }
    if (srcPeerId === dstPeerId) {
      setError("Source peer and destination peer must be different.");
      return;
    }

    const portResult = parseDstPort(proto, dstPort);
    if (!portResult.valid) {
      setError(portResult.error ?? "Invalid destination port.");
      return;
    }

    setSubmitting(true);
    try {
      await api.createAcl({
        src_peer_id: srcPeerId,
        dst_peer_id: dstPeerId,
        proto,
        dst_port: portResult.value,
        bidirectional,
        remark: remark.trim(),
      });
      onCreated();
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.message} (${err.code})`);
      } else {
        setError("Failed to create ACL rule.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  const showPortInput = proto === "tcp" || proto === "udp";

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm dark:bg-black/80">
      <div className="w-full max-w-lg overflow-visible rounded-xl border border-strong bg-surface shadow-2xl">
        <div className="flex items-center justify-between border-b border-subtle px-5 py-4">
          <h3 className="text-base font-semibold text-primary">Create Peer ACL Rule</h3>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close create ACL modal"
            className="rounded-lg p-1 text-muted hover:bg-surface-hover hover:text-primary"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4 p-5">
          {error && (
            <div className="flex items-center gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-700 dark:text-rose-200">
              <AlertTriangle className="h-4 w-4 shrink-0 text-rose-500 dark:text-rose-400" />
              <span>{error}</span>
            </div>
          )}

          {peers.length < 2 && (
            <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-800 dark:text-amber-200">
              At least two peers are required to create a peer-to-peer ACL rule.
            </div>
          )}

          <div>
            <label
              htmlFor="acl-src-peer"
              className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
            >
              Source Peer *
            </label>
            <SelectDropdown
              id="acl-src-peer"
              value={srcPeerId}
              onChange={handleSrcChange}
              options={srcOptions}
              placeholder="Select source peer"
              emptyText="No peers available"
              disabled={peers.length === 0}
            />
          </div>

          <div>
            <label
              htmlFor="acl-dst-peer"
              className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
            >
              Destination Peer *
            </label>
            <SelectDropdown
              id="acl-dst-peer"
              value={dstPeerId}
              onChange={setDstPeerId}
              options={dstOptions}
              placeholder={
                peers.length < 2 ? "Add a second peer to select target" : "Select destination peer"
              }
              emptyText="No peers available"
              disabled={peers.length === 0}
            />
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="acl-proto"
                className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
              >
                Protocol
              </label>
              <SelectDropdown
                id="acl-proto"
                value={proto}
                onChange={handleProtoChange}
                options={ACL_PROTO_OPTIONS}
              />
            </div>

            {showPortInput && (
              <div>
                <label
                  htmlFor="acl-dst-port"
                  className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
                >
                  Destination Port (Optional)
                </label>
                <input
                  id="acl-dst-port"
                  type="number"
                  min={1}
                  max={65535}
                  value={dstPort}
                  onChange={(e) => handlePortChange(e.target.value)}
                  placeholder="All ports (*)"
                  className="w-full rounded-lg border border-subtle bg-input px-3 py-2 font-mono text-sm text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none"
                />
              </div>
            )}
          </div>

          {showPortInput && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="mr-1 text-[11px] text-muted">Presets:</span>
              {PORT_PRESETS.map((preset) => {
                const active = dstPort.trim() === String(preset.port);
                return (
                  <button
                    key={preset.port}
                    type="button"
                    onClick={() => handlePresetClick(preset.port)}
                    className={`rounded-md border px-2 py-0.5 font-mono text-[11px] transition ${
                      active
                        ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                        : "border-subtle bg-surface-subtle text-secondary hover:border-strong hover:text-primary"
                    }`}
                  >
                    {preset.label}
                  </button>
                );
              })}
              {dstPort.trim() && (
                <button
                  type="button"
                  onClick={() => setDstPort("")}
                  className="rounded-md border border-subtle bg-surface px-2 py-0.5 text-[11px] text-secondary hover:text-primary"
                >
                  All ports
                </button>
              )}
            </div>
          )}

          <div className="flex items-center justify-between rounded-lg border border-subtle bg-surface-subtle px-4 py-3">
            <div>
              <div className="flex items-center gap-2 text-xs font-semibold text-primary">
                <ArrowLeftRight className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                Bidirectional Access
              </div>
              <p className="mt-0.5 text-[11px] text-secondary">
                Allow traffic in both directions (Source ↔ Destination).
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={bidirectional}
              onClick={() => {
                setBidirectionalTouched(true);
                setBidirectional((v) => !v);
              }}
              className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors ${
                bidirectional ? "bg-emerald-600" : "bg-strong"
              }`}
            >
              <span
                className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow transition ${
                  bidirectional ? "translate-x-5" : "translate-x-0"
                }`}
              />
            </button>
          </div>

          <div>
            <label
              htmlFor="acl-remark"
              className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
            >
              Remark (Optional)
            </label>
            <input
              id="acl-remark"
              type="text"
              value={remark}
              onChange={(e) => setRemark(e.target.value)}
              placeholder="Allow Alice SSH to jump host"
              className="w-full rounded-lg border border-subtle bg-input px-3 py-2 text-sm text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none"
            />
          </div>

          <div className="flex justify-end gap-2.5 border-t border-subtle pt-4">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-subtle bg-surface px-4 py-2 text-xs font-medium text-secondary hover:border-strong hover:bg-surface-hover hover:text-primary"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting || peers.length < 2}
              className="rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              {submitting ? "Creating..." : "Create ACL Rule"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

function EditAclModal({
  acl,
  onClose,
  onUpdated,
}: {
  acl: PeerAclView;
  onClose: () => void;
  onUpdated: (updated: PeerAclView) => void;
}) {
  const [proto, setProto] = useState<AclProtocol>(acl.proto);
  const [dstPort, setDstPort] = useState(acl.dst_port !== null ? String(acl.dst_port) : "");
  const [bidirectional, setBidirectional] = useState(acl.bidirectional);
  const [remark, setRemark] = useState(acl.remark);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function handleProtoChange(nextValue: string) {
    const nextProto = nextValue as AclProtocol;
    setProto(nextProto);
    if (nextProto !== "tcp" && nextProto !== "udp") {
      setDstPort("");
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);

    const portResult = parseDstPort(proto, dstPort);
    if (!portResult.valid) {
      setError(portResult.error ?? "Invalid destination port.");
      return;
    }

    setSubmitting(true);
    try {
      const updated = await api.updateAcl(acl.id, {
        proto,
        dst_port: portResult.value,
        bidirectional,
        remark: remark.trim(),
      });
      onUpdated(updated);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.message} (${err.code})`);
      } else {
        setError("Failed to update ACL rule.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  const showPortInput = proto === "tcp" || proto === "udp";

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm dark:bg-black/80">
      <div className="w-full max-w-lg overflow-visible rounded-xl border border-strong bg-surface shadow-2xl">
        <div className="flex items-center justify-between border-b border-subtle px-5 py-4">
          <div>
            <h3 className="text-base font-semibold text-primary">Edit ACL Rule</h3>
            <p className="mt-0.5 font-mono text-xs text-secondary">
              {acl.src_alias} ({acl.src_tunnel_ip}) → {acl.dst_alias} ({acl.dst_tunnel_ip})
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close edit ACL modal"
            className="rounded-lg p-1 text-muted hover:bg-surface-hover hover:text-primary"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4 p-5">
          {error && (
            <div className="flex items-center gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-700 dark:text-rose-200">
              <AlertTriangle className="h-4 w-4 shrink-0 text-rose-500 dark:text-rose-400" />
              <span>{error}</span>
            </div>
          )}

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="edit-acl-proto"
                className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
              >
                Protocol
              </label>
              <SelectDropdown
                id="edit-acl-proto"
                value={proto}
                onChange={handleProtoChange}
                options={ACL_PROTO_OPTIONS}
              />
            </div>

            {showPortInput && (
              <div>
                <label
                  htmlFor="edit-acl-dst-port"
                  className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
                >
                  Destination Port (Optional)
                </label>
                <input
                  id="edit-acl-dst-port"
                  type="number"
                  min={1}
                  max={65535}
                  value={dstPort}
                  onChange={(e) => setDstPort(e.target.value)}
                  placeholder="All ports (*)"
                  className="w-full rounded-lg border border-subtle bg-input px-3 py-2 font-mono text-sm text-primary placeholder-muted focus:border-emerald-500/60 focus:outline-none"
                />
              </div>
            )}
          </div>

          {showPortInput && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="mr-1 text-[11px] text-muted">Presets:</span>
              {PORT_PRESETS.map((preset) => {
                const active = dstPort.trim() === String(preset.port);
                return (
                  <button
                    key={preset.port}
                    type="button"
                    onClick={() => setDstPort(String(preset.port))}
                    className={`rounded-md border px-2 py-0.5 font-mono text-[11px] transition ${
                      active
                        ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                        : "border-subtle bg-surface-subtle text-secondary hover:border-strong hover:text-primary"
                    }`}
                  >
                    {preset.label}
                  </button>
                );
              })}
              {dstPort.trim() && (
                <button
                  type="button"
                  onClick={() => setDstPort("")}
                  className="rounded-md border border-subtle bg-surface px-2 py-0.5 text-[11px] text-secondary hover:text-primary"
                >
                  All ports
                </button>
              )}
            </div>
          )}

          <div className="flex items-center justify-between rounded-lg border border-subtle bg-surface-subtle px-4 py-3">
            <div>
              <div className="flex items-center gap-2 text-xs font-semibold text-primary">
                <ArrowLeftRight className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                Bidirectional Access
              </div>
              <p className="mt-0.5 text-[11px] text-secondary">
                Allow traffic in both directions (Source ↔ Destination).
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={bidirectional}
              onClick={() => setBidirectional((v) => !v)}
              className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors ${
                bidirectional ? "bg-emerald-600" : "bg-strong"
              }`}
            >
              <span
                className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow transition ${
                  bidirectional ? "translate-x-5" : "translate-x-0"
                }`}
              />
            </button>
          </div>

          <div>
            <label
              htmlFor="edit-acl-remark"
              className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-secondary"
            >
              Remark
            </label>
            <input
              id="edit-acl-remark"
              type="text"
              value={remark}
              onChange={(e) => setRemark(e.target.value)}
              className="w-full rounded-lg border border-subtle bg-input px-3 py-2 text-sm text-primary focus:border-emerald-500/60 focus:outline-none"
            />
          </div>

          <div className="flex justify-end gap-2.5 border-t border-subtle pt-4">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-subtle bg-surface px-4 py-2 text-xs font-medium text-secondary hover:border-strong hover:bg-surface-hover hover:text-primary"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              {submitting ? "Saving..." : "Save Changes"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

function DeleteAclModal({
  acl,
  onClose,
  onDeleted,
}: {
  acl: PeerAclView;
  onClose: () => void;
  onDeleted: (deletedId: string) => void;
}) {
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleConfirm() {
    setSubmitting(true);
    setError(null);
    try {
      await api.deleteAcl(acl.id);
      onDeleted(acl.id);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.message} (${err.code})`);
      } else {
        setError("Failed to delete ACL rule.");
      }
      setSubmitting(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm dark:bg-black/80">
      <div className="w-full max-w-md overflow-hidden rounded-xl border border-strong bg-surface shadow-2xl">
        <div className="border-b border-subtle px-5 py-4">
          <h3 className="text-base font-semibold text-primary">Delete ACL Rule</h3>
          <p className="mt-0.5 text-xs text-secondary">
            <span className="font-semibold text-primary">{acl.src_alias}</span>{" "}
            {acl.bidirectional ? "↔" : "→"}{" "}
            <span className="font-semibold text-primary">{acl.dst_alias}</span>
          </p>
        </div>

        <div className="space-y-4 p-5">
          {error && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-700 dark:text-rose-200">
              {error}
            </div>
          )}
          <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3.5 text-xs text-rose-900 dark:text-rose-100">
            This immediately removes the peer pair from the{" "}
            <span className="font-mono font-semibold">allowed_peer_pairs</span> nftables set and
            deletes the rule from SQLite.
          </div>

          <div className="flex justify-end gap-2.5">
            <button
              type="button"
              onClick={onClose}
              disabled={submitting}
              className="rounded-lg border border-subtle bg-surface px-4 py-2 text-xs font-medium text-secondary hover:border-strong hover:bg-surface-hover hover:text-primary"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={() => void handleConfirm()}
              disabled={submitting}
              className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-4 py-2 text-xs font-semibold text-white hover:bg-rose-500 disabled:opacity-50"
            >
              <Trash2 className="h-3.5 w-3.5" />
              {submitting ? "Deleting..." : "Delete Rule"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
