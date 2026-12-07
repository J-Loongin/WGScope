# WGScope Phase 1 API Contract (`/api/v1`)

This document is the single source of truth for the REST API shared between `wgscoped` (Rust backend), `web/` (Vite+ React frontend), and `verifier`.

## General Conventions

- **Base URL**: `/api/v1`
- **Content-Type**: `application/json`
- **Timestamps**: ISO-8601 UTC strings (e.g. `2026-12-07T02:45:00Z`), or `null`.
- **Error Envelope**:
  All `4xx`/`5xx` responses return JSON:
  ```json
  {
    "error": {
      "code": "STRING_CODE",
      "message": "Human readable message"
    }
  }
  ```
  Standard error codes: `UNAUTHORIZED`, `INVALID_CREDENTIALS`, `ALREADY_INITIALIZED`, `VALIDATION_ERROR`, `NOT_FOUND`, `CONFLICT`, `INTERFACE_NOT_CONFIGURED`, `IP_POOL_EXHAUSTED`, `INTERNAL_ERROR`.

---

## Authentication & Sessions

- **Cookie**: `wgscope_session` (`HttpOnly`, `SameSite=Lax`, `Path=/`, optional `Secure` when `--secure-cookie` is enabled).
- **Storage**: Server generates a 32-byte random token, sets it in the cookie, and stores its SHA-256 hex digest in SQLite `sessions` table with a 24h TTL.
- **Auth Guard**:
  - Public endpoints: `GET /api/v1/health`, `GET /api/v1/auth/status`, `POST /api/v1/auth/setup`, `POST /api/v1/auth/login`.
  - All other `/api/v1/*` routes MUST return `401 UNAUTHORIZED` when unauthenticated.

### `GET /api/v1/health`
Response `200`:
```json
{
  "status": "ok",
  "version": "0.1.0",
  "mode": "linux"
}
```
(`mode` is `"linux"` or `"mock"`.)

### `GET /api/v1/auth/status`
Response `200`:
```json
{
  "initialized": false,
  "authenticated": false,
  "username": null
}
```

### `POST /api/v1/auth/setup`
Creates the single admin user (Argon2id hash), logs an audit entry, creates a session, and sets `wgscope_session` cookie.
Returns `409 ALREADY_INITIALIZED` if an admin already exists.
Request:
```json
{
  "username": "admin",
  "password": "strongpassword123"
}
```
Validation: `username` non-empty (trimmed, 1..=64 chars), `password` min 8 chars.
Response `201`:
```json
{
  "username": "admin"
}
```

### `POST /api/v1/auth/login`
Request:
```json
{
  "username": "admin",
  "password": "strongpassword123"
}
```
Response `200` (sets `wgscope_session` cookie, logs audit entry):
```json
{
  "username": "admin"
}
```
Failure: `401 INVALID_CREDENTIALS`.

### `POST /api/v1/auth/logout`
Deletes current session, clears cookie.
Response `204` (empty body).

### `POST /api/v1/auth/password`
Verifies `current_password`, updates Argon2id hash, revokes all other sessions, logs audit entry.
Request:
```json
{
  "current_password": "oldpassword123",
  "new_password": "newstrongpassword123"
}
```
Validation: `new_password` min 8 chars.
Response `204` (empty body).

---

## Overview

### `GET /api/v1/overview`
Response `200`:
```json
{
  "interface": {
    "configured": true,
    "name": "wg0",
    "state": "up",
    "listen_port": 51820,
    "endpoint": "47.122.104.92",
    "address_cidr": "10.88.0.1/24",
    "public_key": "base64...",
    "nft_isolate_clients": true,
    "nft_active": true
  },
  "stats": {
    "total_peers": 3,
    "enabled_peers": 2,
    "online_peers": 1,
    "total_rx_bytes": 1048576,
    "total_tx_bytes": 2097152
  },
  "driver_mode": "mock"
}
```
Notes:
- `interface.state` is `"up"`, `"down"`, or `"unconfigured"`.
- If unconfigured, `listen_port`, `endpoint`, `address_cidr`, `public_key` may be `null` (or defaults) and `configured: false`, `state: "unconfigured"`.
- A peer is `online` when `enabled === true` and `last_handshake_at` is within the last 180 seconds.

---

## Interface (`wg0`)

### `GET /api/v1/interface`
NEVER returns server `private_key`.
Response `200`:
```json
{
  "configured": true,
  "name": "wg0",
  "state": "up",
  "listen_port": 51820,
  "endpoint": "47.122.104.92",
  "address_cidr": "10.88.0.1/24",
  "dns": "1.1.1.1, 8.8.8.8",
  "mtu": 1420,
  "public_key": "base64...",
  "nft_isolate_clients": true,
  "nft_active": true,
  "updated_at": "2026-12-07T02:45:00Z"
}
```
When unconfigured, returns `200` with `configured: false`, `name: "wg0"`, `state: "unconfigured"`, `listen_port: 51820`, `endpoint: ""`, `address_cidr: "10.88.0.1/24"`, `dns: ""`, `mtu: 1420`, `public_key: null`, `nft_isolate_clients: true`, `nft_active: false`, `updated_at: null`.

### `PUT /api/v1/interface`
Updates mutable interface metadata (`listen_port`, `endpoint`, `address_cidr`, `dns`, `mtu`, `nft_isolate_clients`), applies `nftables` isolation toggle immediately, updates `/etc/wireguard/wg0.conf` backup, and logs an audit event. Returns `404 INTERFACE_NOT_CONFIGURED` if interface has never been initialized/rebuilt.
Request:
```json
{
  "listen_port": 51820,
  "endpoint": "47.122.104.92",
  "address_cidr": "10.88.0.1/24",
  "dns": "1.1.1.1",
  "mtu": 1420,
  "nft_isolate_clients": true
}
```
Response `200`: same shape as `GET /api/v1/interface`.

### `POST /api/v1/interface/rebuild`
Initializes or rebuilds `wg0`:
- On Linux: backs up existing `/etc/wireguard/wg0.conf` with a timestamp (`wg0.conf.bak.<timestamp>`) if present.
- Generates a new server X25519 keypair if none exists or if `regenerate_server_key` is `true`.
- Recreates/configures `wg0` with all enabled peers from SQLite.
- Applies `table inet wgscope` (`nftables`) rules according to `nft_isolate_clients`.
- Writes `/etc/wireguard/wg0.conf` (`0600`) backup and logs an audit event.
Request:
```json
{
  "address_cidr": "10.88.0.1/24",
  "listen_port": 51820,
  "endpoint": "47.122.104.92",
  "dns": "1.1.1.1",
  "mtu": 1420,
  "nft_isolate_clients": true,
  "regenerate_server_key": false
}
```
Response `200`: same shape as `GET /api/v1/interface`.

### `GET /api/v1/interface/config-preview`
Returns `404 INTERFACE_NOT_CONFIGURED` if not configured.
Response `200`:
```json
{
  "content": "[Interface]\nAddress = 10.88.0.1/24\nListenPort = 51820\nPrivateKey = <REDACTED>\n..."
}
```

---

## Peers

**Critical security invariant**: Client private keys are generated in memory during creation (`POST /api/v1/peers`) and key rotation (`POST /api/v1/peers/:id/rotate-keys`), returned once inside `provisioning.client_config`, and **NEVER** persisted in SQLite (`peers` table has NO `private_key` column).

### `PeerWithRuntime` Shape
```json
{
  "id": "uuid-or-id-string",
  "alias": "alice-macbook",
  "remark": "Alice work laptop",
  "tunnel_ip": "10.88.0.2/32",
  "public_key": "base64...",
  "has_preshared_key": true,
  "client_allowed_ips": "10.88.0.0/24",
  "persistent_keepalive": 25,
  "enabled": true,
  "created_at": "2026-12-07T02:45:00Z",
  "updated_at": "2026-12-07T02:45:00Z",
  "runtime": {
    "online": false,
    "endpoint": null,
    "last_handshake_at": null,
    "rx_bytes": 0,
    "tx_bytes": 0
  }
}
```

### `GET /api/v1/peers`
Query params:
- `q`: optional substring filter matching `alias`, `tunnel_ip`, or `remark` (case-insensitive).
- `status`: `all` (default) | `online` | `offline` | `disabled`.
Response `200`:
```json
{
  "items": [ /* PeerWithRuntime[] */ ]
}
```

### `POST /api/v1/peers`
Requires `wg_interface` to be configured (`409` or `400` `INTERFACE_NOT_CONFIGURED` if unconfigured).
Request:
```json
{
  "alias": "alice-macbook",
  "remark": "Alice work laptop",
  "tunnel_ip": null,
  "client_allowed_ips": "10.88.0.0/24",
  "persistent_keepalive": 25,
  "enable_preshared_key": true
}
```
Defaults when omitted/null:
- `tunnel_ip`: auto-allocated next unused `/32` host IP inside `wg_interface.address_cidr` (excluding network, broadcast, and server IP). If provided, validated to be inside `wg_interface.address_cidr`, not the server IP, and unused.
- `remark`: `""`
- `client_allowed_ips`: defaults to interface subnet (e.g. `10.88.0.0/24`, normalized network CIDR of `address_cidr`).
- `persistent_keepalive`: `25`
- `enable_preshared_key`: `true`

Response `201`:
```json
{
  "peer": { /* PeerWithRuntime */ },
  "provisioning": {
    "one_time_warning": "Client private key is generated once and is not stored on the server. Save or scan this configuration now.",
    "client_config": "[Interface]\nPrivateKey = ...\nAddress = 10.88.0.2/32\n...\n\n[Peer]\nPublicKey = ...\nPresharedKey = ...\nEndpoint = 47.122.104.92:51820\nAllowedIPs = 10.88.0.0/24\nPersistentKeepalive = 25\n"
  }
}
```

### `PATCH /api/v1/peers/:id`
Updates mutable peer fields (`alias`, `remark`, `client_allowed_ips`, `persistent_keepalive`, `enabled`).
- Enabling hot-adds peer to `wg0`.
- Disabling hot-removes peer from `wg0` while preserving DB row.
- Updates `wg0.conf` backup and logs audit event.
Request (all fields optional):
```json
{
  "alias": "alice-mbp-new",
  "remark": "Updated",
  "client_allowed_ips": "0.0.0.0/0",
  "persistent_keepalive": 25,
  "enabled": false
}
```
Response `200`: `PeerWithRuntime`.

### `POST /api/v1/peers/:id/rotate-keys`
Generates new client X25519 keypair + optional PSK (preserving `has_preshared_key` or defaulting to `true`) in memory, updates DB (`public_key`, `preshared_key`), hot-swaps peer on `wg0` (removes old public key, adds new if `enabled`), updates `wg0.conf` backup, and logs audit event.
Response `200`:
```json
{
  "peer": { /* PeerWithRuntime */ },
  "provisioning": {
    "one_time_warning": "Client private key is generated once and is not stored on the server. Save or scan this configuration now.",
    "client_config": "[Interface]\nPrivateKey = ...\n..."
  }
}
```

### `DELETE /api/v1/peers/:id`
Hot-removes peer from `wg0`, deletes row from SQLite, updates `wg0.conf` backup, logs audit event.
Response `204` (empty body).

---

## Audit Logs

### `GET /api/v1/audit-logs`
Query params: `limit` (default `50`, max `200`), `offset` (default `0`).
Response `200`:
```json
{
  "items": [
    {
      "id": 1,
      "actor": "admin",
      "action": "peer.create",
      "target": "alice-macbook (10.88.0.2/32)",
      "details": "{\"has_preshared_key\":true}",
      "created_at": "2026-12-07T02:45:00Z"
    }
  ],
  "total": 1
}
```
