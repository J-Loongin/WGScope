import { AlertTriangle, ChevronLeft, ChevronRight, ClipboardList, RefreshCw } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { ApiError, api } from "../api/client.ts";
import type { AuditLogEntry } from "../api/types.ts";
import { formatDateTime } from "../utils/format.ts";

const PAGE_SIZE = 25;

function actionBadgeClass(action: string): string {
  if (action.includes("delete") || action.includes("revoke") || action.includes("expire")) {
    return "border-rose-500/25 bg-rose-500/10 text-rose-700 dark:text-rose-300";
  }
  if (action.includes("rotate") || action.includes("rebuild")) {
    return "border-amber-500/25 bg-amber-500/10 text-amber-700 dark:text-amber-300";
  }
  if (action.includes("create") || action.includes("setup")) {
    return "border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300";
  }
  return "border-subtle bg-surface-subtle text-secondary";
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
          <h1 className="text-2xl font-semibold tracking-tight text-primary">Audit Logs</h1>
          <p className="mt-0.5 text-[13px] text-secondary">
            Immutable operator actions across authentication, wg0 interface, and peer lifecycle.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void loadLogs(true)}
          disabled={refreshing}
          className="inline-flex items-center gap-1.5 rounded-lg border border-subtle bg-surface px-3 py-2 text-xs font-medium text-secondary shadow-xs transition hover:border-strong hover:bg-surface-hover hover:text-primary disabled:opacity-50 dark:shadow-none"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      {error && (
        <div className="flex items-center gap-2.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-700 dark:text-rose-200">
          <AlertTriangle className="h-4 w-4 shrink-0 text-rose-500 dark:text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      <div className="overflow-hidden rounded-xl border border-subtle bg-surface shadow-xs dark:shadow-none">
        <div className="flex items-center justify-between border-b border-subtle px-5 py-3.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-primary">
            <ClipboardList className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
            <span>Event Ledger</span>
          </div>
          <span className="font-mono text-xs text-secondary">
            {total} total {total === 1 ? "event" : "events"}
          </span>
        </div>

        {loading ? (
          <div className="flex h-48 items-center justify-center text-xs text-secondary">
            Loading audit trail...
          </div>
        ) : items.length === 0 ? (
          <div className="px-5 py-12 text-center text-xs text-muted">
            No audit events recorded yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-subtle bg-surface-subtle text-[11px] uppercase tracking-wider text-muted">
                  <th className="px-4 py-3 font-medium">Timestamp</th>
                  <th className="px-4 py-3 font-medium">Actor</th>
                  <th className="px-4 py-3 font-medium">Action</th>
                  <th className="px-4 py-3 font-medium">Target</th>
                  <th className="px-4 py-3 font-medium">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-subtle">
                {items.map((entry) => (
                  <tr key={entry.id} className="transition hover:bg-surface-hover">
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-secondary">
                      {formatDateTime(entry.created_at)}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono font-medium text-primary">
                      {entry.actor}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <span
                        className={`inline-block rounded border px-2 py-0.5 font-mono text-[11px] font-medium ${actionBadgeClass(entry.action)}`}
                      >
                        {entry.action}
                      </span>
                    </td>
                    <td className="max-w-[240px] truncate px-4 py-3 font-mono text-primary">
                      {entry.target || "—"}
                    </td>
                    <td className="max-w-[360px] truncate px-4 py-3 font-mono text-[11px] text-secondary">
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

        <div className="flex items-center justify-between border-t border-subtle bg-surface-subtle px-5 py-3">
          <span className="font-mono text-xs text-secondary">
            Page {currentPage} of {totalPages}
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={offset === 0 || loading}
              onClick={() => setOffset((prev) => Math.max(0, prev - PAGE_SIZE))}
              className="inline-flex items-center gap-1 rounded-lg border border-subtle bg-surface px-3 py-1.5 text-xs font-medium text-secondary transition hover:border-strong hover:bg-surface-hover hover:text-primary disabled:cursor-not-allowed disabled:opacity-40"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
              Previous
            </button>
            <button
              type="button"
              disabled={offset + PAGE_SIZE >= total || loading}
              onClick={() => setOffset((prev) => prev + PAGE_SIZE)}
              className="inline-flex items-center gap-1 rounded-lg border border-subtle bg-surface px-3 py-1.5 text-xs font-medium text-secondary transition hover:border-strong hover:bg-surface-hover hover:text-primary disabled:cursor-not-allowed disabled:opacity-40"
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
