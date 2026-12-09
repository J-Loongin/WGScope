import {
  Activity,
  ClipboardList,
  LayoutDashboard,
  LogOut,
  Network,
  ServerCog,
  Shield,
  ShieldCheck,
  Users,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { api, setUnauthorizedHandler } from "./api/client.ts";
import type {
  AuthStatusResponse,
  DriverMode,
  OverviewResponse,
  PeerWithRuntime,
} from "./api/types.ts";
import { AclsPage } from "./components/AclsPage.tsx";
import { AuditLogsPage } from "./components/AuditLogsPage.tsx";
import { AuthGate } from "./components/AuthGate.tsx";
import { FlowsPage, type FlowEdgeFilter, type FlowNodeFilter } from "./components/FlowsPage.tsx";
import { InterfaceSettingsPage } from "./components/InterfaceSettingsPage.tsx";
import { OverviewPage } from "./components/OverviewPage.tsx";
import { PeersPage } from "./components/PeersPage.tsx";
import { ShareClaimPage } from "./components/ShareClaimPage.tsx";
import { DriverModeBadge, InterfaceStateBadge } from "./components/StatusBadges.tsx";
import { ThemeToggle } from "./components/ThemeToggle.tsx";
import { TopologyPage } from "./components/TopologyPage.tsx";

type NavTab = "overview" | "topology" | "peers" | "flows" | "acls" | "interface" | "audit";

export function App() {
  const shareMatch =
    typeof window !== "undefined" ? window.location.pathname.match(/^\/share\/([^/]+)$/) : null;
  if (shareMatch) {
    return <ShareClaimPage token={decodeURIComponent(shareMatch[1])} />;
  }

  return <MainApp />;
}

function MainApp() {
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [driverMode, setDriverMode] = useState<DriverMode | null>(null);
  const [version, setVersion] = useState<string | null>(null);
  const [overviewMeta, setOverviewMeta] = useState<OverviewResponse | null>(null);
  const [bootError, setBootError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<NavTab>("overview");
  const [flowFilterPeer, setFlowFilterPeer] = useState<PeerWithRuntime | null>(null);
  const [flowFilterNode, setFlowFilterNode] = useState<FlowNodeFilter | null>(null);
  const [flowFilterEdge, setFlowFilterEdge] = useState<FlowEdgeFilter | null>(null);
  const [loggingOut, setLoggingOut] = useState(false);

  const refreshOverviewMeta = useCallback(async () => {
    try {
      const ov = await api.getOverview();
      setOverviewMeta(ov);
      setDriverMode(ov.driver_mode);
    } catch {
      // Handled by unauthorized handler or individual page views
    }
  }, []);

  const bootstrap = useCallback(async () => {
    setBootError(null);
    try {
      const [status, health] = await Promise.all([
        api.getAuthStatus(),
        api.getHealth().catch(() => null),
      ]);
      setAuthStatus(status);
      if (health) {
        setDriverMode(health.mode);
        setVersion(health.version);
      }
      if (status.initialized && status.authenticated) {
        void refreshOverviewMeta();
      }
    } catch {
      setBootError("Unable to reach WGScope API server.");
    }
  }, [refreshOverviewMeta]);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setAuthStatus((prev) =>
        prev
          ? { ...prev, authenticated: false, username: null }
          : { initialized: true, authenticated: false, username: null },
      );
      setOverviewMeta(null);
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  useEffect(() => {
    void bootstrap();
  }, [bootstrap]);

  async function handleLogout() {
    setLoggingOut(true);
    try {
      await api.logout();
    } catch {
      // Clear local auth state even if session already expired
    } finally {
      setLoggingOut(false);
      setOverviewMeta(null);
      setFlowFilterPeer(null);
      setFlowFilterNode(null);
      setFlowFilterEdge(null);
      setAuthStatus((prev) => ({
        initialized: prev?.initialized ?? true,
        authenticated: false,
        username: null,
      }));
    }
  }

  if (bootError) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center bg-canvas px-4 text-center">
        <div className="max-w-md rounded-xl border border-rose-500/30 bg-surface p-6 shadow-xs dark:shadow-none">
          <h1 className="text-base font-semibold text-primary">Connection Error</h1>
          <p className="mt-2 text-xs text-secondary">{bootError}</p>
          <button
            type="button"
            onClick={() => void bootstrap()}
            className="mt-4 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500"
          >
            Retry
          </button>
        </div>
      </div>
    );
  }

  if (!authStatus) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-canvas text-xs text-muted">
        Connecting to WGScope...
      </div>
    );
  }

  if (!authStatus.initialized || !authStatus.authenticated) {
    return (
      <AuthGate
        initialized={authStatus.initialized}
        driverMode={driverMode}
        onAuthenticated={(username) => {
          setAuthStatus({
            initialized: true,
            authenticated: true,
            username,
          });
          setActiveTab("overview");
          void refreshOverviewMeta();
        }}
      />
    );
  }

  const navItems: {
    id: NavTab;
    label: string;
    icon: typeof LayoutDashboard;
  }[] = [
    { id: "overview", label: "Overview", icon: LayoutDashboard },
    { id: "topology", label: "Topology", icon: Network },
    { id: "peers", label: "Peers", icon: Users },
    { id: "flows", label: "Traffic", icon: Activity },
    { id: "acls", label: "Access Control", icon: ShieldCheck },
    { id: "interface", label: "Interface", icon: ServerCog },
    { id: "audit", label: "Audit Logs", icon: ClipboardList },
  ];

  const interfaceConfigured = overviewMeta?.interface.configured ?? false;

  return (
    <div className="min-h-screen bg-canvas text-primary lg:flex lg:h-screen lg:overflow-hidden">
      {/* Sidebar */}
      <aside className="flex w-full flex-col border-b border-subtle bg-sidebar lg:h-full lg:w-64 lg:shrink-0 lg:border-b-0 lg:border-r">
        <div className="flex items-center justify-between border-b border-subtle px-5 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/10">
              <Shield className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
            </div>
            <div>
              <div className="text-sm font-semibold tracking-tight text-primary">WGScope</div>
              <div className="font-mono text-[10px] text-muted">
                {version ? `v${version}` : "Control Plane"}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2 lg:hidden">
            <ThemeToggle compact />
            <button
              type="button"
              onClick={() => void handleLogout()}
              disabled={loggingOut}
              className="inline-flex items-center gap-1.5 rounded-lg border border-subtle bg-surface px-2.5 py-1.5 text-xs font-medium text-secondary hover:bg-surface-hover hover:text-primary"
            >
              <LogOut className="h-3.5 w-3.5" />
              Logout
            </button>
          </div>
        </div>

        <nav className="flex gap-1 overflow-x-auto p-3 lg:flex-1 lg:flex-col lg:overflow-y-auto">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`flex shrink-0 items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium transition ${
                  active
                    ? "border border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                    : "border border-transparent text-secondary hover:bg-surface-hover hover:text-primary"
                }`}
              >
                <Icon
                  className={`h-4 w-4 ${
                    active ? "text-emerald-600 dark:text-emerald-400" : "text-muted"
                  }`}
                />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="hidden space-y-3 border-t border-subtle p-4 lg:block">
          <div className="space-y-2 rounded-lg border border-subtle bg-surface-subtle p-3">
            <div className="flex items-center justify-between">
              <span className="font-mono text-xs text-secondary">wg0</span>
              {overviewMeta ? (
                <InterfaceStateBadge state={overviewMeta.interface.state} />
              ) : (
                <span className="font-mono text-[11px] text-muted">...</span>
              )}
            </div>
            {driverMode && (
              <div className="flex items-center justify-between pt-0.5">
                <span className="text-[11px] text-muted">Mode</span>
                <DriverModeBadge mode={driverMode} />
              </div>
            )}
          </div>

          <ThemeToggle />

          <div className="flex items-center justify-between gap-2 pt-0.5">
            <div className="min-w-0">
              <div className="text-[10px] uppercase tracking-wider text-muted">Operator</div>
              <div className="truncate font-mono text-xs font-medium text-primary">
                {authStatus.username ?? "admin"}
              </div>
            </div>
            <button
              type="button"
              onClick={() => void handleLogout()}
              disabled={loggingOut}
              title="Sign out"
              className="inline-flex items-center gap-1.5 rounded-lg border border-subtle bg-surface px-2.5 py-1.5 text-xs font-medium text-secondary transition hover:border-strong hover:bg-surface-hover hover:text-primary disabled:opacity-50"
            >
              <LogOut className="h-3.5 w-3.5" />
              Logout
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <main className="min-w-0 flex-1 lg:h-full lg:overflow-y-auto">
        <div
          className={`mx-auto px-4 sm:px-6 lg:px-8 ${
            activeTab === "topology" ? "max-w-[1680px] py-5 lg:py-6" : "max-w-6xl py-6 lg:py-8"
          }`}
        >
          {activeTab === "overview" && (
            <OverviewPage onNavigate={setActiveTab} onDriverModeDetected={setDriverMode} />
          )}
          {activeTab === "topology" && (
            <TopologyPage
              onViewFlowsForNode={(node) => {
                setFlowFilterPeer(null);
                setFlowFilterEdge(null);
                setFlowFilterNode({
                  ip: node.ip,
                  alias: node.alias,
                  peer_id: node.peer_id,
                });
                setActiveTab("flows");
              }}
              onViewFlowsForEdge={(edge) => {
                setFlowFilterPeer(null);
                setFlowFilterNode(null);
                setFlowFilterEdge({
                  src_ip: edge.src_ip,
                  src_alias: edge.src_alias,
                  dst_ip: edge.dst_ip,
                  dst_alias: edge.dst_alias,
                });
                setActiveTab("flows");
              }}
            />
          )}
          {activeTab === "peers" && (
            <PeersPage
              interfaceConfigured={interfaceConfigured}
              onNavigateToInterface={() => setActiveTab("interface")}
              onViewFlows={(peer) => {
                setFlowFilterNode(null);
                setFlowFilterEdge(null);
                setFlowFilterPeer(peer);
                setActiveTab("flows");
              }}
            />
          )}
          {activeTab === "flows" && (
            <FlowsPage
              peerFilter={flowFilterPeer}
              nodeFilter={flowFilterNode}
              edgeFilter={flowFilterEdge}
              onClearPeerFilter={() => setFlowFilterPeer(null)}
              onClearNodeFilter={() => setFlowFilterNode(null)}
              onClearEdgeFilter={() => setFlowFilterEdge(null)}
            />
          )}
          {activeTab === "acls" && (
            <AclsPage onNavigateToInterface={() => setActiveTab("interface")} />
          )}
          {activeTab === "interface" && (
            <InterfaceSettingsPage onInterfaceUpdated={() => void refreshOverviewMeta()} />
          )}
          {activeTab === "audit" && <AuditLogsPage />}
        </div>
      </main>
    </div>
  );
}
