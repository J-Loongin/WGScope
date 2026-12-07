import type {
  ApiErrorEnvelope,
  AuditLogListResponse,
  AuthStatusResponse,
  AuthUserResponse,
  ConfigPreviewResponse,
  CreatePeerRequest,
  HealthResponse,
  InterfaceResponse,
  OverviewResponse,
  PeerListResponse,
  PeerProvisionResponse,
  PeerStatusFilter,
  PeerWithRuntime,
  RebuildInterfaceRequest,
  UpdateInterfaceRequest,
  UpdatePeerRequest,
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

  login: (username: string, password: string): Promise<AuthUserResponse> =>
    request<AuthUserResponse>(
      "/api/v1/auth/login",
      {
        method: "POST",
        body: JSON.stringify({ username, password }),
      },
      false,
    ),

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

  listPeers: (q = "", status: PeerStatusFilter = "all"): Promise<PeerListResponse> => {
    const params = new URLSearchParams();
    if (q.trim()) {
      params.set("q", q.trim());
    }
    if (status && status !== "all") {
      params.set("status", status);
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

  rotatePeerKeys: (id: string): Promise<PeerProvisionResponse> =>
    request<PeerProvisionResponse>(`/api/v1/peers/${encodeURIComponent(id)}/rotate-keys`, {
      method: "POST",
    }),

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
};
