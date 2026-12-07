export type DriverMode = "linux" | "mock";
export type InterfaceState = "up" | "down" | "unconfigured";
export type PeerStatusFilter = "all" | "online" | "offline" | "disabled";

export interface ApiErrorEnvelope {
  error: {
    code: string;
    message: string;
  };
}

export interface HealthResponse {
  status: string;
  version: string;
  mode: DriverMode;
}

export interface AuthStatusResponse {
  initialized: boolean;
  authenticated: boolean;
  username: string | null;
}

export interface AuthUserResponse {
  username: string;
}

export interface OverviewInterface {
  configured: boolean;
  name: string;
  state: InterfaceState;
  listen_port: number | null;
  endpoint: string | null;
  address_cidr: string | null;
  public_key: string | null;
  nft_isolate_clients: boolean;
  nft_active: boolean;
}

export interface OverviewStats {
  total_peers: number;
  enabled_peers: number;
  online_peers: number;
  total_rx_bytes: number;
  total_tx_bytes: number;
}

export interface OverviewResponse {
  interface: OverviewInterface;
  stats: OverviewStats;
  driver_mode: DriverMode;
}

export interface InterfaceResponse {
  configured: boolean;
  name: string;
  state: InterfaceState;
  listen_port: number;
  endpoint: string;
  address_cidr: string;
  dns: string;
  mtu: number;
  public_key: string | null;
  nft_isolate_clients: boolean;
  nft_active: boolean;
  updated_at: string | null;
}

export interface UpdateInterfaceRequest {
  listen_port: number;
  endpoint: string;
  address_cidr: string;
  dns: string;
  mtu: number;
  nft_isolate_clients: boolean;
}

export interface RebuildInterfaceRequest {
  address_cidr: string;
  listen_port: number;
  endpoint: string;
  dns: string;
  mtu: number;
  nft_isolate_clients: boolean;
  regenerate_server_key: boolean;
}

export interface ConfigPreviewResponse {
  content: string;
}

export interface PeerRuntime {
  online: boolean;
  endpoint: string | null;
  last_handshake_at: string | null;
  rx_bytes: number;
  tx_bytes: number;
}

export interface PeerWithRuntime {
  id: string;
  alias: string;
  remark: string;
  tunnel_ip: string;
  public_key: string;
  has_preshared_key: boolean;
  client_allowed_ips: string;
  persistent_keepalive: number;
  enabled: boolean;
  created_at: string;
  updated_at: string;
  runtime: PeerRuntime;
}

export interface PeerListResponse {
  items: PeerWithRuntime[];
}

export interface CreatePeerRequest {
  alias: string;
  remark?: string;
  tunnel_ip?: string | null;
  client_allowed_ips?: string;
  persistent_keepalive?: number;
  enable_preshared_key?: boolean;
}

export interface UpdatePeerRequest {
  alias?: string;
  remark?: string;
  client_allowed_ips?: string;
  persistent_keepalive?: number;
  enabled?: boolean;
}

export interface ProvisioningPayload {
  one_time_warning: string;
  client_config: string;
}

export interface PeerProvisionResponse {
  peer: PeerWithRuntime;
  provisioning: ProvisioningPayload;
}

export interface AuditLogEntry {
  id: number;
  actor: string;
  action: string;
  target: string;
  details: string;
  created_at: string;
}

export interface AuditLogListResponse {
  items: AuditLogEntry[];
  total: number;
}
