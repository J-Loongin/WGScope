import type {
  ApiErrorEnvelope,
  AuditLogListResponse,
  AuthStatusResponse,
  AuthUserResponse,
  ClaimShareLinkResponse,
  ConfigPreviewResponse,
  CreateGroupRequest,
  CreatePeerAclRequest,
  CreatePeerRequest,
  CreateShareLinkRequest,
  CreateShareLinkResponse,
  FirewallDropListResponse,
  FlowListResponse,
  FlowRange,
  FlowStatusResponse,
  FlowSummaryResponse,
  FlowTopologyParams,
  FlowTopologyResponse,
  HealthResponse,
  InterfaceResponse,
  IpAlias,
  IpAliasListResponse,
  ListDropsParams,
  ListFlowsParams,
  OverviewResponse,
  PeerAclListResponse,
  PeerAclView,
  PeerGroupListResponse,
  PeerGroupView,
  PeerListResponse,
  PeerProvisionResponse,
  PeerStatusFilter,
  PeerWithRuntime,
  RebuildInterfaceRequest,
  RotatePeerKeysRequest,
  ShareLinkMetadata,
  TotpEnableResponse,
  TotpSetupResponse,
  UpdateGroupRequest,
  UpdateInterfaceRequest,
  UpdatePeerAclRequest,
  UpdatePeerRequest,
  UpsertIpAliasRequest,
} from "./types.ts";

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

async function request<T>(path: string, options: RequestInit = {}, notifyOn401 = true): Promise<T> {
  const headers = new Headers(options.headers);
  if (options.body !== undefined && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const response = await fetch(path, {
    ...options,
    headers,
    credentials: "same-origin",
  });

  if (!response.ok) {
    let code = "HTTP_ERROR";
    let message = `Request failed with status ${response.status}`;
    try {
      const text = await response.text();
      if (text) {
        const parsed = JSON.parse(text) as Partial<ApiErrorEnvelope>;
        if (parsed.error?.code && parsed.error?.message) {
          code = parsed.error.code;
          message = parsed.error.message;
        }
      }
    } catch {
      // Ignore parse error and fall back to generic status message
    }

    if (response.status === 401 && notifyOn401 && unauthorizedHandler) {
      unauthorizedHandler();
    }

    throw new ApiError(response.status, code, message);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  return (await response.json()) as T;
}

export const api = {
  getHealth: (): Promise<HealthResponse> => request<HealthResponse>("/api/v1/health", {}, false),

  getAuthStatus: (): Promise<AuthStatusResponse> =>
    request<AuthStatusResponse>("/api/v1/auth/status", {}, false),

  setupAdmin: (username: string, password: string): Promise<AuthUserResponse> =>
    request<AuthUserResponse>(
      "/api/v1/auth/setup",
      {
        method: "POST",
        body: JSON.stringify({ username, password }),
      },
      false,
    ),

  login: (username: string, password: string, totp_code?: string): Promise<AuthUserResponse> =>
    request<AuthUserResponse>(
      "/api/v1/auth/login",
      {
        method: "POST",
        body: JSON.stringify({
          username,
          password,
          ...(totp_code?.trim() ? { totp_code: totp_code.trim() } : {}),
        }),
      },
      false,
    ),

  setupTotp: (): Promise<TotpSetupResponse> =>
    request<TotpSetupResponse>("/api/v1/auth/totp/setup", { method: "POST" }),

  enableTotp: (code: string): Promise<TotpEnableResponse> =>
    request<TotpEnableResponse>("/api/v1/auth/totp/enable", {
      method: "POST",
      body: JSON.stringify({ code: code.trim() }),
    }),

  disableTotp: (password: string, code: string): Promise<void> =>
    request<void>("/api/v1/auth/totp/disable", {
      method: "POST",
      body: JSON.stringify({ password, code: code.trim() }),
    }),

  logout: (): Promise<void> => request<void>("/api/v1/auth/logout", { method: "POST" }, false),

  changePassword: (current_password: string, new_password: string): Promise<void> =>
    request<void>("/api/v1/auth/password", {
      method: "POST",
      body: JSON.stringify({ current_password, new_password }),
    }),

  getOverview: (): Promise<OverviewResponse> => request<OverviewResponse>("/api/v1/overview"),

  getInterface: (): Promise<InterfaceResponse> => request<InterfaceResponse>("/api/v1/interface"),

  updateInterface: (payload: UpdateInterfaceRequest): Promise<InterfaceResponse> =>
    request<InterfaceResponse>("/api/v1/interface", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),

  rebuildInterface: (payload: RebuildInterfaceRequest): Promise<InterfaceResponse> =>
    request<InterfaceResponse>("/api/v1/interface/rebuild", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  getConfigPreview: (): Promise<ConfigPreviewResponse> =>
    request<ConfigPreviewResponse>("/api/v1/interface/config-preview"),

  listPeers: (
    q = "",
    status: PeerStatusFilter = "all",
    groupId = "all",
  ): Promise<PeerListResponse> => {
    const params = new URLSearchParams();
    if (q.trim()) {
      params.set("q", q.trim());
    }
    if (status && status !== "all") {
      params.set("status", status);
    }
    if (groupId && groupId !== "all") {
      params.set("group_id", groupId);
    }
    const qs = params.toString();
    return request<PeerListResponse>(`/api/v1/peers${qs ? `?${qs}` : ""}`);
  },

  createPeer: (payload: CreatePeerRequest): Promise<PeerProvisionResponse> =>
    request<PeerProvisionResponse>("/api/v1/peers", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  updatePeer: (id: string, payload: UpdatePeerRequest): Promise<PeerWithRuntime> =>
    request<PeerWithRuntime>(`/api/v1/peers/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),

  rotatePeerKeys: (id: string, payload?: RotatePeerKeysRequest): Promise<PeerProvisionResponse> =>
    request<PeerProvisionResponse>(`/api/v1/peers/${encodeURIComponent(id)}/rotate-keys`, {
      method: "POST",
      ...(payload ? { body: JSON.stringify(payload) } : {}),
    }),

  createShareLink: (
    id: string,
    payload: CreateShareLinkRequest,
  ): Promise<CreateShareLinkResponse> =>
    request<CreateShareLinkResponse>(`/api/v1/peers/${encodeURIComponent(id)}/share-link`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  inspectShareLink: (token: string): Promise<ShareLinkMetadata> =>
    request<ShareLinkMetadata>(`/api/v1/share/${encodeURIComponent(token)}`, {}, false),

  claimShareLink: (token: string, passcode?: string): Promise<ClaimShareLinkResponse> =>
    request<ClaimShareLinkResponse>(
      `/api/v1/share/${encodeURIComponent(token)}/claim`,
      {
        method: "POST",
        body: JSON.stringify(passcode?.trim() ? { passcode: passcode.trim() } : {}),
      },
      false,
    ),

  deletePeer: (id: string): Promise<void> =>
    request<void>(`/api/v1/peers/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),

  listAuditLogs: (limit = 50, offset = 0): Promise<AuditLogListResponse> => {
    const params = new URLSearchParams({
      limit: String(limit),
      offset: String(offset),
    });
    return request<AuditLogListResponse>(`/api/v1/audit-logs?${params.toString()}`);
  },

  getFlowStatus: (): Promise<FlowStatusResponse> =>
    request<FlowStatusResponse>("/api/v1/flows/status"),

  listFlows: (query: ListFlowsParams = {}): Promise<FlowListResponse> => {
    const params = new URLSearchParams();
    if (query.from) {
      params.set("from", query.from);
    }
    if (query.to) {
      params.set("to", query.to);
    }
    if (query.src_ip?.trim()) {
      params.set("src_ip", query.src_ip.trim());
    }
    if (query.dst_ip?.trim()) {
      params.set("dst_ip", query.dst_ip.trim());
    }
    if (query.peer_id) {
      params.set("peer_id", query.peer_id);
    }
    if (query.proto && query.proto !== "all") {
      params.set("proto", query.proto);
    }
    if (query.port !== undefined && Number.isInteger(query.port) && query.port > 0) {
      params.set("port", String(query.port));
    }
    if (query.q?.trim()) {
      params.set("q", query.q.trim());
    }
    if (query.sort) {
      params.set("sort", query.sort);
    }
    if (query.limit !== undefined) {
      params.set("limit", String(query.limit));
    }
    if (query.offset !== undefined) {
      params.set("offset", String(query.offset));
    }
    const qs = params.toString();
    return request<FlowListResponse>(`/api/v1/flows${qs ? `?${qs}` : ""}`);
  },

  getFlowsSummary: (
    range: FlowRange = "1h",
    from?: string,
    to?: string,
  ): Promise<FlowSummaryResponse> => {
    const params = new URLSearchParams({ range });
    if (from) {
      params.set("from", from);
    }
    if (to) {
      params.set("to", to);
    }
    return request<FlowSummaryResponse>(`/api/v1/flows/summary?${params.toString()}`);
  },

  getFlowsTopology: (params: FlowTopologyParams = {}): Promise<FlowTopologyResponse> => {
    const search = new URLSearchParams({ range: params.range ?? "1h" });
    if (params.from) {
      search.set("from", params.from);
    }
    if (params.to) {
      search.set("to", params.to);
    }
    return request<FlowTopologyResponse>(`/api/v1/flows/topology?${search.toString()}`);
  },

  listAliases: (): Promise<IpAliasListResponse> => request<IpAliasListResponse>("/api/v1/aliases"),

  upsertAlias: (payload: UpsertIpAliasRequest): Promise<IpAlias> =>
    request<IpAlias>("/api/v1/aliases", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),

  deleteAlias: (ip: string): Promise<void> =>
    request<void>(`/api/v1/aliases/${encodeURIComponent(ip)}`, {
      method: "DELETE",
    }),

  listAcls: (): Promise<PeerAclListResponse> => request<PeerAclListResponse>("/api/v1/acls"),

  createAcl: (payload: CreatePeerAclRequest): Promise<PeerAclView> =>
    request<PeerAclView>("/api/v1/acls", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  updateAcl: (id: string, payload: UpdatePeerAclRequest): Promise<PeerAclView> =>
    request<PeerAclView>(`/api/v1/acls/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),

  deleteAcl: (id: string): Promise<void> =>
    request<void>(`/api/v1/acls/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),

  listDrops: (query: ListDropsParams = {}): Promise<FirewallDropListResponse> => {
    const params = new URLSearchParams();
    if (query.proto && query.proto !== "all") {
      params.set("proto", query.proto);
    }
    if (query.q?.trim()) {
      params.set("q", query.q.trim());
    }
    if (query.limit !== undefined) {
      params.set("limit", String(query.limit));
    }
    if (query.offset !== undefined) {
      params.set("offset", String(query.offset));
    }
    const qs = params.toString();
    return request<FirewallDropListResponse>(`/api/v1/acls/drops${qs ? `?${qs}` : ""}`);
  },

  clearDrops: (): Promise<void> => request<void>("/api/v1/acls/drops", { method: "DELETE" }),

  listGroups: (): Promise<PeerGroupListResponse> =>
    request<PeerGroupListResponse>("/api/v1/groups"),

  createGroup: (payload: CreateGroupRequest): Promise<PeerGroupView> =>
    request<PeerGroupView>("/api/v1/groups", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  updateGroup: (id: string, payload: UpdateGroupRequest): Promise<PeerGroupView> =>
    request<PeerGroupView>(`/api/v1/groups/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),

  deleteGroup: (id: string): Promise<void> =>
    request<void>(`/api/v1/groups/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
};
