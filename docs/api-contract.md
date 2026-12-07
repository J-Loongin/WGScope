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


---

# Phase 2 API Contract Additions (Flows, Custom IP Aliases, Peer-to-Peer ACLs)

All Phase 2 routes require an authenticated `wgscope_session` cookie (returning `401 UNAUTHORIZED` when unauthenticated).

---

## Traffic Flows (5-Tuple eBPF Telemetry)

### `GET /api/v1/flows/status`
Returns eBPF collector / mock collector status.
Response `200`:
```json
{
  "mode": "ebpf",
  "attached": true,
  "interface": "wg0",
  "active_map_entries": 42,
  "retention_days": 30,
  "flush_interval_secs": 10,
  "last_error": null
}
```
Notes:
- `mode` is `"ebpf"` | `"mock"` | `"unavailable"`.
- `last_error` is `string | null`.

### `GET /api/v1/flows`
Lists 1-minute bucketed bidirectional 5-tuple flow records ordered by `last_seen_at DESC` (or `total_bytes DESC`).
Query params:
- `from` (optional ISO-8601 UTC timestamp; defaults to 1 hour ago when both `from` and `to` omitted)
- `to` (optional ISO-8601 UTC timestamp)
- `src_ip` (optional exact IPv4 match, e.g. `10.88.0.2`)
- `dst_ip` (optional exact IPv4 match)
- `peer_id` (optional peer ID; matches records where either `src_ip` or `dst_ip` equals the peer's IPv4 address without `/32`)
- `proto` (optional: `all` | `TCP` | `UDP` | `ICMP` | `OTHER`, case-insensitive)
- `port` (optional u16 matching `dst_port` or `src_port`)
- `q` (optional case-insensitive substring matching `src_ip`, `dst_ip`, `src_alias_snapshot`, `dst_alias_snapshot`, `proto`, or port string)
- `sort`: `last_seen` (default) | `bytes`
- `limit` (default `50`, max `200`), `offset` (default `0`)

Response `200`:
```json
{
  "items": [
    {
      "id": 1,
      "bucket_start": "2026-12-07T04:10:00Z",
      "first_seen_at": "2026-12-07T04:10:05Z",
      "last_seen_at": "2026-12-07T04:10:55Z",
      "src_ip": "10.88.0.2",
      "src_port": 54120,
      "src_alias_snapshot": "wg-client",
      "dst_ip": "10.88.0.1",
      "dst_port": 22,
      "dst_alias_snapshot": "wg-server",
      "proto": "TCP",
      "bytes_sent": 4096,
      "bytes_recv": 16384,
      "total_bytes": 20480,
      "packets_sent": 18,
      "packets_recv": 24
    }
  ],
  "total": 1
}
```

### `GET /api/v1/flows/summary`
Aggregated traffic timeseries & Top N breakdown for the selected time range.
Query params:
- `range`: `15m` | `1h` (default) | `6h` | `24h` | `7d`
- `from`, `to` (optional ISO-8601 UTC overrides)

Response `200`:
```json
{
  "range": "1h",
  "total_bytes_sent": 102400,
  "total_bytes_recv": 409600,
  "total_flows": 25,
  "timeseries": [
    {
      "bucket": "2026-12-07T04:10:00Z",
      "bytes_sent": 4096,
      "bytes_recv": 16384,
      "flows": 3
    }
  ],
  "top_sources": [
    {
      "ip": "10.88.0.2",
      "alias": "wg-client",
      "bytes_sent": 40960,
      "bytes_recv": 102400,
      "total_bytes": 143360,
      "flows": 12
    }
  ],
  "top_destinations": [
    {
      "ip": "10.88.0.1",
      "alias": "wg-server",
      "bytes_sent": 40960,
      "bytes_recv": 102400,
      "total_bytes": 143360,
      "flows": 12
    }
  ],
  "top_ports": [
    {
      "proto": "TCP",
      "port": 443,
      "total_bytes": 300000,
      "flows": 10
    }
  ]
}
```

---

## Custom IP Aliases

Allows administrators to assign readable aliases to non-peer IPs (such as the `wg0` gateway IP `10.88.0.1`, server LAN services, or external targets) for flow auditing.

### `GET /api/v1/aliases`
Response `200`:
```json
{
  "items": [
    {
      "ip": "10.88.0.1",
      "alias": "wg-server-gateway",
      "remark": "Public WireGuard hub",
      "created_at": "2026-12-07T04:00:00Z",
      "updated_at": "2026-12-07T04:00:00Z"
    }
  ]
}
```

### `PUT /api/v1/aliases`
Creates or updates an IP alias (upserts by IPv4 address). Logs audit entry `alias.upsert`.
Request:
```json
{
  "ip": "10.88.0.1",
  "alias": "wg-server-gateway",
  "remark": "Public WireGuard hub"
}
```
Validation: `ip` must be a valid IPv4 address; `alias` non-empty (trimmed, 1..=64 chars).
Response `200`: `IpAlias`.

### `DELETE /api/v1/aliases/:ip`
Deletes custom alias by IPv4 address (404 `NOT_FOUND` if absent). Logs audit entry `alias.delete`.
Response `204` (empty body).

---

## Peer-to-Peer Whitelist ACLs (`nftables` Named Set)

When `wg_interface.nft_isolate_clients` is `true`, client-to-client forwarding on `wg0` is blocked by default except for pairs explicitly permitted by enabled `peer_acls` rules.

### `PeerAclView` Shape
```json
{
  "id": "uuid-string",
  "src_peer_id": "peer-a-id",
  "src_alias": "alice-macbook",
  "src_tunnel_ip": "10.88.0.2/32",
  "dst_peer_id": "peer-b-id",
  "dst_alias": "jump-host",
  "dst_tunnel_ip": "10.88.0.3/32",
  "bidirectional": true,
  "enabled": true,
  "active_in_firewall": true,
  "remark": "Allow Alice SSH to jump host",
  "created_at": "2026-12-07T04:00:00Z",
  "updated_at": "2026-12-07T04:00:00Z"
}
```
(`active_in_firewall` is `true` when `enabled === true`, both peers are `enabled`, and `nft_isolate_clients === true` & `nft_active === true`.)

### `GET /api/v1/acls`
Response `200`:
```json
{
  "items": [ /* PeerAclView[] */ ],
  "nft_isolate_clients": true,
  "nft_active": true,
  "ip_forward_enabled": true
}
```

### `POST /api/v1/acls`
Creates a peer-to-peer allow rule, immediately syncs `table inet wgscope` (`allowed_peer_pairs` set), and logs audit entry `acl.create`.
Request:
```json
{
  "src_peer_id": "peer-a-id",
  "dst_peer_id": "peer-b-id",
  "bidirectional": true,
  "remark": "Allow Alice to jump host"
}
```
Validation:
- `src_peer_id != dst_peer_id` (`400 VALIDATION_ERROR`).
- Both peers must exist (`404 NOT_FOUND` if missing).
- Duplicate `(src_peer_id, dst_peer_id)` pair returns `409 CONFLICT`.
Response `201`: `PeerAclView`.

### `PATCH /api/v1/acls/:id`
Updates `bidirectional`, `enabled`, and/or `remark`, immediately syncs `table inet wgscope`, and logs audit entry `acl.update`.
Request:
```json
{
  "bidirectional": false,
  "enabled": true,
  "remark": "One-way only"
}
```
Response `200`: `PeerAclView`.

### `DELETE /api/v1/acls/:id`
Deletes ACL rule, immediately syncs `table inet wgscope`, and logs audit entry `acl.delete`.
Response `204` (empty body).
