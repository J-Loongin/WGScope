import { AlertTriangle, ChevronLeft, ChevronRight, ClipboardList, RefreshCw } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { ApiError, api } from "../api/client.ts";
import type { AuditLogEntry } from "../api/types.ts";
import { formatDateTime } from "../utils/format.ts";

const PAGE_SIZE = 25;

function actionBadgeClass(action: string): string {
  if (action.includes("delete") || action.includes("revoke")) {
    return "border-rose-500/30 bg-rose-500/10 text-rose-300";
  }
  if (action.includes("rotate") || action.includes("rebuild")) {
    return "border-amber-500/30 bg-amber-500/10 text-amber-300";
  }
  if (action.includes("create") || action.includes("setup")) {
    return "border-emerald-500/30 bg-emerald-500/10 text-emerald-300";
  }
  return "border-cyan-500/30 bg-cyan-500/10 text-cyan-300";
}

function formatDetails(raw: string): string {
  if (!raw) {
    return "—";
  }
  try {
    const parsed = JSON.parse(raw) as unknown;
    return JSON.stringify(parsed);
  } catch {
    return raw;
  }
}

export function AuditLogsPage() {
  const [items, setItems] = useState<AuditLogEntry[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadLogs = useCallback(
    async (isManual = false) => {
      if (isManual) {
        setRefreshing(true);
      }
      try {
        const res = await api.listAuditLogs(PAGE_SIZE, offset);
        setItems(res.items);
        setTotal(res.total);
        setError(null);
      } catch (err) {
        if (err instanceof ApiError) {
          setError(`${err.message} (${err.code})`);
        } else {
          setError("Failed to fetch audit logs.");
        }
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [offset],
  );

  useEffect(() => {
    void loadLogs(false);
  }, [loadLogs]);

  const currentPage = Math.floor(offset / PAGE_SIZE) + 1;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-zinc-100">Audit Logs</h1>
          <p className="mt-0.5 text-xs text-zinc-400">
            Immutable operator actions across authentication, wg0 interface, and peer lifecycle.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void loadLogs(true)}
          disabled={refreshing}
          className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-200 transition hover:border-zinc-700 hover:bg-zinc-800 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      {error && (
        <div className="flex items-center gap-2.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      <div className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/70">
        <div className="flex items-center justify-between border-b border-zinc-800 px-5 py-3.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
            <ClipboardList className="h-4 w-4 text-emerald-400" />
            <span>Event Ledger</span>
          </div>
          <span className="font-mono text-xs text-zinc-400">
            {total} total {total === 1 ? "event" : "events"}
          </span>
        </div>

        {loading ? (
          <div className="flex h-48 items-center justify-center text-xs text-zinc-400">
            Loading audit trail...
          </div>
        ) : items.length === 0 ? (
          <div className="px-5 py-12 text-center text-xs text-zinc-500">
            No audit events recorded yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-zinc-800 bg-zinc-950/60 text-[11px] uppercase tracking-wider text-zinc-500">
                  <th className="px-4 py-3 font-medium">Timestamp</th>
                  <th className="px-4 py-3 font-medium">Actor</th>
                  <th className="px-4 py-3 font-medium">Action</th>
                  <th className="px-4 py-3 font-medium">Target</th>
                  <th className="px-4 py-3 font-medium">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/80">
                {items.map((entry) => (
                  <tr key={entry.id} className="hover:bg-zinc-900">
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-zinc-400">
                      {formatDateTime(entry.created_at)}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono font-medium text-zinc-200">
                      {entry.actor}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <span
                        className={`inline-block rounded border px-2 py-0.5 font-mono text-[11px] font-medium ${actionBadgeClass(entry.action)}`}
                      >
                        {entry.action}
                      </span>
                    </td>
                    <td className="max-w-[240px] truncate px-4 py-3 font-mono text-zinc-200">
                      {entry.target || "—"}
                    </td>
                    <td className="max-w-[360px] truncate px-4 py-3 font-mono text-[11px] text-zinc-400">
                      <span title={formatDetails(entry.details)}>
                        {formatDetails(entry.details)}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="flex items-center justify-between border-t border-zinc-800 bg-zinc-950/60 px-5 py-3">
          <span className="font-mono text-xs text-zinc-400">
            Page {currentPage} of {totalPages}
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={offset === 0 || loading}
              onClick={() => setOffset((prev) => Math.max(0, prev - PAGE_SIZE))}
              className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
              Previous
            </button>
            <button
              type="button"
              disabled={offset + PAGE_SIZE >= total || loading}
              onClick={() => setOffset((prev) => prev + PAGE_SIZE)}
              className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:cursor-not-allowed disabled:opacity-40"
            >
              Next
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
