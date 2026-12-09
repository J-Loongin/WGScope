export type DriverMode = "linux" | "mock";
export type InterfaceState = "up" | "down" | "unconfigured";
export type PeerStatusFilter = "all" | "online" | "offline" | "disabled" | "expired";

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
  totp_enabled?: boolean;
}

export interface TotpSetupResponse {
  secret: string;
  otpauth_uri: string;
}

export interface TotpEnableResponse {
  recovery_codes: string[];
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
  nat_enabled: boolean;
  nat_active: boolean;
  ip_forward_enabled: boolean;
}

export interface OverviewStats {
  total_peers: number;
  enabled_peers: number;
  online_peers: number;
  total_rx_bytes: number;
  total_tx_bytes: number;
  lifetime_rx_bytes: number;
  lifetime_tx_bytes: number;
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
  nat_enabled: boolean;
  nat_egress_interface: string;
  detected_egress_interface: string | null;
  available_egress_interfaces: string[];
  nat_active: boolean;
  ip_forward_enabled: boolean;
  active_routed_subnets: string[];
  updated_at: string | null;
}

export interface UpdateInterfaceRequest {
  listen_port: number;
  endpoint: string;
  address_cidr: string;
  dns: string;
  mtu: number;
  nft_isolate_clients: boolean;
  nat_enabled?: boolean;
  nat_egress_interface?: string;
  enable_ip_forward?: boolean;
}

export interface RebuildInterfaceRequest {
  address_cidr: string;
  listen_port: number;
  endpoint: string;
  dns: string;
  mtu: number;
  nft_isolate_clients: boolean;
  nat_enabled?: boolean;
  nat_egress_interface?: string;
  enable_ip_forward?: boolean;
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

export interface PeerGroupSummary {
  id: string;
  name: string;
}

export interface PeerGroupMemberSummary {
  peer_id: string;
  alias: string;
  tunnel_ip: string;
  enabled: boolean;
}

export interface PeerGroupView {
  id: string;
  name: string;
  description: string;
  member_count: number;
  members: PeerGroupMemberSummary[];
  created_at: string;
  updated_at: string;
}

export interface PeerGroupListResponse {
  items: PeerGroupView[];
}

export interface CreateGroupRequest {
  name: string;
  description?: string;
  member_peer_ids?: string[];
}

export interface UpdateGroupRequest {
  name?: string;
  description?: string;
  member_peer_ids?: string[];
}

export interface PeerWithRuntime {
  id: string;
  alias: string;
  remark: string;
  tunnel_ip: string;
  public_key: string;
  has_preshared_key: boolean;
  client_allowed_ips: string;
  routed_subnets: string[];
  groups: PeerGroupSummary[];
  persistent_keepalive: number;
  enabled: boolean;
  expires_at: string | null;
  expired: boolean;
  lifetime_rx_bytes: number;
  lifetime_tx_bytes: number;
  quota_bytes: number | null;
  quota_used_bytes: number;
  quota_exceeded: boolean;
  quota_exceeded_at: string | null;
  rate_limit_down_kbps: number | null;
  rate_limit_up_kbps: number | null;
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
  routed_subnets?: string[];
  group_ids?: string[];
  persistent_keepalive?: number;
  enable_preshared_key?: boolean;
  expires_at?: string | null;
  quota_bytes?: number | null;
  rate_limit_down_kbps?: number | null;
  rate_limit_up_kbps?: number | null;
}

export interface UpdatePeerRequest {
  alias?: string;
  remark?: string;
  client_allowed_ips?: string;
  routed_subnets?: string[];
  group_ids?: string[];
  persistent_keepalive?: number;
  enabled?: boolean;
  expires_at?: string | null;
  quota_bytes?: number | null;
  reset_quota?: boolean;
  rate_limit_down_kbps?: number | null;
  rate_limit_up_kbps?: number | null;
}

export interface RotatePeerKeysRequest {
  enable_preshared_key?: boolean;
  client_allowed_ips?: string;
  sync_advertised_subnets?: boolean;
}

export interface CreateShareLinkRequest {
  client_config: string;
  ttl_secs?: number;
  passcode?: string;
}

export interface CreateShareLinkResponse {
  token: string;
  expires_at: string;
  requires_passcode: boolean;
}

export interface ShareLinkMetadata {
  peer_id: string;
  peer_alias: string;
  tunnel_ip: string;
  expires_at: string;
  requires_passcode: boolean;
}

export interface ClaimShareLinkResponse {
  peer_id: string;
  peer_alias: string;
  tunnel_ip: string;
  client_config: string;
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

export type FlowCollectorMode = "ebpf" | "mock" | "unavailable";
export type FlowProto = "TCP" | "UDP" | "ICMP" | "OTHER";
export type FlowProtoFilter = "all" | FlowProto;
export type FlowSort = "last_seen" | "bytes";
export type FlowRange = "15m" | "1h" | "6h" | "24h" | "7d";

export interface FlowStatusResponse {
  mode: FlowCollectorMode;
  attached: boolean;
  interface: string;
  active_map_entries: number;
  retention_days: number;
  flush_interval_secs: number;
  last_error: string | null;
}

export interface FlowRecord {
  id: number;
  bucket_start: string;
  first_seen_at: string;
  last_seen_at: string;
  src_ip: string;
  src_port: number;
  src_alias_snapshot: string;
  src_routed_via_ip: string | null;
  src_routed_via_alias: string | null;
  src_routed_via_subnet: string | null;
  dst_ip: string;
  dst_port: number;
  dst_alias_snapshot: string;
  dst_routed_via_ip: string | null;
  dst_routed_via_alias: string | null;
  dst_routed_via_subnet: string | null;
  proto: string;
  bytes_sent: number;
  bytes_recv: number;
  total_bytes: number;
  packets_sent: number;
  packets_recv: number;
}

export interface FlowListResponse {
  items: FlowRecord[];
  total: number;
}

export interface ListFlowsParams {
  from?: string;
  to?: string;
  src_ip?: string;
  dst_ip?: string;
  peer_id?: string;
  proto?: FlowProtoFilter;
  port?: number;
  q?: string;
  sort?: FlowSort;
  limit?: number;
  offset?: number;
}

export interface FlowTimeseriesPoint {
  bucket: string;
  bytes_sent: number;
  bytes_recv: number;
  flows: number;
}

export interface FlowTopEndpoint {
  ip: string;
  alias: string;
  routed_via_ip: string | null;
  routed_via_alias: string | null;
  routed_via_subnet: string | null;
  bytes_sent: number;
  bytes_recv: number;
  total_bytes: number;
  flows: number;
}

export interface FlowTopPort {
  proto: string;
  port: number;
  total_bytes: number;
  flows: number;
}

export interface FlowSummaryResponse {
  range: FlowRange;
  total_bytes_sent: number;
  total_bytes_recv: number;
  total_flows: number;
  timeseries: FlowTimeseriesPoint[];
  top_sources: FlowTopEndpoint[];
  top_destinations: FlowTopEndpoint[];
  top_ports: FlowTopPort[];
}

export interface IpAlias {
  ip: string;
  alias: string;
  remark: string;
  created_at: string;
  updated_at: string;
}

export interface IpAliasListResponse {
  items: IpAlias[];
}

export interface UpsertIpAliasRequest {
  ip: string;
  alias: string;
  remark?: string;
}

export type TopologyNodeRole = "hub" | "peer" | "external";

export interface TopologyNode {
  ip: string;
  alias: string;
  role: TopologyNodeRole;
  peer_id: string | null;
  online: boolean;
  enabled: boolean;
  is_broadcast: boolean;
  routed_subnets: string[];
  routed_via_ip: string | null;
  routed_via_alias: string | null;
  routed_via_subnet: string | null;
  bytes_sent: number;
  bytes_recv: number;
  total_bytes: number;
  flow_count: number;
}

export interface TopologyEdge {
  src_ip: string;
  src_alias: string;
  dst_ip: string;
  dst_alias: string;
  bytes_sent: number;
  bytes_recv: number;
  total_bytes: number;
  flow_count: number;
  protocols: string[];
}

export interface FlowTopologyResponse {
  range: FlowRange;
  nodes: TopologyNode[];
  edges: TopologyEdge[];
}

export interface FlowTopologyParams {
  range?: FlowRange;
  from?: string;
  to?: string;
}

export type AclProtocol = "any" | "tcp" | "udp" | "icmp";
export type AclEndpointType = "peer" | "group";

export interface PeerAclView {
  id: string;
  src_type: AclEndpointType;
  src_id: string;
  src_label: string;
  src_sublabel: string;
  dst_type: AclEndpointType;
  dst_id: string;
  dst_label: string;
  dst_sublabel: string;
  src_peer_id: string | null;
  src_alias: string;
  src_tunnel_ip: string;
  dst_peer_id: string | null;
  dst_alias: string;
  dst_tunnel_ip: string;
  proto: AclProtocol;
  dst_port: number | null;
  bidirectional: boolean;
  enabled: boolean;
  active_in_firewall: boolean;
  expanded_pair_count: number;
  remark: string;
  created_at: string;
  updated_at: string;
}

export interface PeerAclListResponse {
  items: PeerAclView[];
  nft_isolate_clients: boolean;
  nft_active: boolean;
  ip_forward_enabled: boolean;
}

export interface CreatePeerAclRequest {
  src_type?: AclEndpointType;
  src_id?: string;
  dst_type?: AclEndpointType;
  dst_id?: string;
  src_peer_id?: string;
  dst_peer_id?: string;
  proto?: AclProtocol;
  dst_port?: number | null;
  bidirectional: boolean;
  remark?: string;
}

export interface UpdatePeerAclRequest {
  proto?: AclProtocol;
  dst_port?: number | null;
  bidirectional?: boolean;
  enabled?: boolean;
  remark?: string;
}

export type CreateAclRequest = CreatePeerAclRequest;
export type UpdateAclRequest = UpdatePeerAclRequest;

export interface FirewallDropCounter {
  packets: number;
  bytes: number;
}

export interface FirewallDropRecord {
  id: number;
  occurred_at: string;
  src_ip: string;
  src_port: number;
  src_alias: string;
  src_peer_id: string | null;
  dst_ip: string;
  dst_port: number;
  dst_alias: string;
  dst_peer_id: string | null;
  proto: string;
  packet_len: number;
  in_iface: string;
  out_iface: string;
  reason: string;
}

export interface FirewallDropListResponse {
  items: FirewallDropRecord[];
  total: number;
  counter: FirewallDropCounter;
  logging_active: boolean;
}

export interface ListDropsParams {
  proto?: FlowProtoFilter;
  q?: string;
  limit?: number;
  offset?: number;
}
