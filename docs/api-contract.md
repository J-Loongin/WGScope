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
- `client_allowed_ips`: defaults to the interface subnet (e.g. `10.88.0.0/24`, normalized network CIDR of `address_cidr`) plus all active `routed_subnets` advertised by other enabled peers (excluding any `routed_subnets` declared by this peer itself).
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
Generates new client X25519 keypair + optional PSK (preserving `has_preshared_key` unless overridden) in memory, optionally syncs active advertised `routed_subnets` from other enabled peers into `client_allowed_ips` (default `true`, skipped for full-tunnel `0.0.0.0/0` or `::/0`), updates DB (`public_key`, `preshared_key`, `client_allowed_ips`), hot-swaps peer on `wg0` (removes old public key, adds new if `enabled`), updates `wg0.conf` backup, and logs audit event.
Optional Request Body:
```json
{
  "enable_preshared_key": true,
  "sync_advertised_subnets": true,
  "client_allowed_ips": "10.88.0.0/24, 192.168.10.0/24"
}
```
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
- `peer_id` (optional peer ID; matches records where either `src_ip` or `dst_ip` equals the peer's IPv4 address without `/32` or falls inside any of that peer's `routed_subnets`)
- `proto` (optional: `all` | `TCP` | `UDP` | `ICMP` | `OTHER`, case-insensitive)
- `port` (optional u16 matching `dst_port` or `src_port`)
- `q` (optional case-insensitive substring matching `src_ip`, `dst_ip`, resolved `src_alias_snapshot` / `dst_alias_snapshot`, `src_routed_via_*` / `dst_routed_via_*`, `proto`, or port string)
- `sort`: `last_seen` (default) | `bytes`
- `limit` (default `50`, max `200`), `offset` (default `0`)

Response `200` (each item resolves `src_alias_snapshot` / `dst_alias_snapshot` against current peer / interface / custom IP aliases and attributes routed LAN endpoints via `*_routed_via_*`):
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
      "src_routed_via_ip": null,
      "src_routed_via_alias": null,
      "src_routed_via_subnet": null,
      "dst_ip": "10.88.0.1",
      "dst_port": 22,
      "dst_alias_snapshot": "wg-server",
      "dst_routed_via_ip": null,
      "dst_routed_via_alias": null,
      "dst_routed_via_subnet": null,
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
      "routed_via_ip": null,
      "routed_via_alias": null,
      "routed_via_subnet": null,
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
      "routed_via_ip": null,
      "routed_via_alias": null,
      "routed_via_subnet": null,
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


---

# Phase 3 API Contract Additions (Boot Reconciliation, L4 ACLs, Peer Expiry, Persistent Peer Traffic, Traffic Topology)

All Phase 3 additions preserve full backwards compatibility with Phase 1 & Phase 2 endpoints and require an authenticated `wgscope_session` cookie.

---

## Persistent Peer Traffic & Peer Expiration

### `PeerWithRuntime` Additions
Each peer object returned by `GET /api/v1/peers`, `POST /api/v1/peers`, `PATCH /api/v1/peers/:id`, and `POST /api/v1/peers/:id/rotate-keys` includes:
- `expires_at`: `string | null` (ISO-8601 UTC timestamp, or `null` if never expires)
- `expired`: `boolean` (`true` when `expires_at` is non-null and `expires_at <= now`)
- `lifetime_rx_bytes`: `number` (persisted historical cumulative RX bytes across reboots/`wg0` rebuilds/rotations + current unsynced kernel delta)
- `lifetime_tx_bytes`: `number` (persisted historical cumulative TX bytes across reboots/`wg0` rebuilds/rotations + current unsynced kernel delta)
- Existing `runtime.rx_bytes` and `runtime.tx_bytes` continue to report the current kernel session counters.

### `OverviewResponse.stats` Additions
`GET /api/v1/overview` `stats` object includes:
- `lifetime_rx_bytes`: `number` (sum of `lifetime_rx_bytes` across all peers)
- `lifetime_tx_bytes`: `number` (sum of `lifetime_tx_bytes` across all peers)

### `GET /api/v1/peers`
Adds `expired` to allowed `status` filter values:
- `status`: `all` (default) | `online` | `offline` | `disabled` | `expired`

### `POST /api/v1/peers`
Accepts optional `expires_at?: string | null`:
- If `null` or omitted, peer never expires.
- If non-null string, must parse as ISO-8601 UTC timestamp strictly in the future (`> now`), otherwise returns `400 VALIDATION_ERROR`.

### `PATCH /api/v1/peers/:id`
Accepts optional `expires_at?: string | null`:
- Omitted: leave `expires_at` unchanged.
- `null`: clear `expires_at` (never expires).
- `string`: set `expires_at` (must parse as ISO-8601 UTC strictly in the future).
- Attempting to set `enabled: true` when the peer is expired (and `expires_at` is not cleared or extended to the future in the same request) returns `400 VALIDATION_ERROR`.
- Disabling a peer snapshots its current kernel RX/TX delta into `total_rx_bytes`/`total_tx_bytes` and resets `last_kernel_rx_bytes`/`last_kernel_tx_bytes` to `0` before removing it from `wg0`.

### Background Expiry & Boot Reconciliation
- On startup (before HTTP bind), `wgscoped` sweeps expired peers (`peer.expire` audit log, `actor: "system"`), brings up `wg0` if `wg_interface.configured == 1` and kernel `wg0` link is down/missing (`interface.boot_reconcile` audit log, `actor: "system"`), syncs `nftables`, and starts the background `peer_expiry` sweep loop (`--peer-expiry-check-secs`, default `30`).

---

## Port / Protocol-Granular Peer ACLs

### `PeerAclView` Additions
Each ACL item includes:
- `proto`: `"any" | "tcp" | "udp" | "icmp"` (default `"any"`)
- `dst_port`: `number | null` (`1..=65535`, only valid when `proto` is `"tcp"` or `"udp"`; `null` means all ports)

### `POST /api/v1/acls`
Request additions:
```json
{
  "src_peer_id": "peer-a-id",
  "dst_peer_id": "peer-b-id",
  "proto": "tcp",
  "dst_port": 22,
  "bidirectional": false,
  "remark": "Allow Alice SSH to jump host"
}
```
Validation:
- `proto` defaults to `"any"`; case-insensitive `"any" | "tcp" | "udp" | "icmp"`, otherwise `400 VALIDATION_ERROR`.
- `dst_port`: if provided and non-null, must be `1..=65535` AND `proto` must be `"tcp"` or `"udp"` (setting `dst_port` with `"any"` or `"icmp"` returns `400 VALIDATION_ERROR`).
- Uniqueness key is `(src_peer_id, dst_peer_id, proto, COALESCE(dst_port, 0))`; duplicate returns `409 CONFLICT`.

### `PATCH /api/v1/acls/:id`
Accepts optional `proto?: "any" | "tcp" | "udp" | "icmp"` and optional `dst_port?: number | null` in addition to `bidirectional`, `enabled`, `remark`. Validates resulting `(proto, dst_port)` pair and uniqueness (`409 CONFLICT` on collision), then atomically syncs `table inet wgscope`.

---

## Traffic Topology

### `GET /api/v1/flows/topology`
Query params:
- `range`: `15m` | `1h` (default) | `6h` | `24h` | `7d`
- `from`, `to` (optional ISO-8601 UTC overrides)

Response `200`:
```json
{
  "range": "1h",
  "nodes": [
    {
      "ip": "10.88.0.1",
      "alias": "wg0-server",
      "role": "hub",
      "peer_id": null,
      "online": true,
      "enabled": true,
      "bytes_sent": 4096,
      "bytes_recv": 8192,
      "total_bytes": 12288,
      "flow_count": 5
    },
    {
      "ip": "10.88.0.2",
      "alias": "wg-client",
      "role": "peer",
      "peer_id": "uuid...",
      "online": true,
      "enabled": true,
      "bytes_sent": 8192,
      "bytes_recv": 4096,
      "total_bytes": 12288,
      "flow_count": 5
    }
  ],
  "edges": [
    {
      "src_ip": "10.88.0.2",
      "src_alias": "wg-client",
      "dst_ip": "10.88.0.1",
      "dst_alias": "wg-server",
      "bytes_sent": 8192,
      "bytes_recv": 4096,
      "total_bytes": 12288,
      "flow_count": 5,
      "protocols": ["TCP:22", "ICMP"]
    }
  ]
}
```
Notes:
- `role` is `"hub"` for the `wg0` interface host IP, `"peer"` for configured WireGuard peers, and `"external"` for any other observed IP in `flow_records`.
- `is_broadcast` is `true` for `external` nodes matching `255.255.255.255`, `224.0.0.0/4` multicast, or the broadcast address of the WireGuard subnet / any active `routed_subnets` (`false` otherwise).
- `routed_subnets` lists the IPv4 CIDRs advertised by a peer (`[]` on `hub` and `external`).
- When an `external` IP falls within an enabled peer's `routed_subnets`, `routed_via_ip`, `routed_via_alias`, and `routed_via_subnet` identify the longest-prefix-matching gateway peer (`null` otherwise).
- `protocols` lists distinct `"PROTO:PORT"` (or `"ICMP"` / `"OTHER"`) strings ordered by total bytes descending (capped at top 8).

---

## Phase 4 Additions (Peer Groups, Subnet Router, Outbound NAT, Firewall Drops)

### Peer Groups
- `GET /api/v1/groups` -> `{ items: PeerGroupView[] }`
- `POST /api/v1/groups` `{ name, description?, member_peer_ids? }` -> `201 PeerGroupView`
- `PATCH /api/v1/groups/:id` `{ name?, description?, member_peer_ids? }` -> `200 PeerGroupView` (syncs `nftables` dynamically)
- `DELETE /api/v1/groups/:id` -> `204 No Content` (cascades memberships & group ACLs, syncs `nftables`)

### Peer Subnets & Groups
- `GET /api/v1/peers` adds optional `?group_id=...` query parameter; each `PeerWithRuntime` now includes `routed_subnets: string[]` and `groups: { id, name }[]`.
- `POST /api/v1/peers` & `PATCH /api/v1/peers/:id` accept optional `routed_subnets?: string[]` (validated IPv4 CIDRs, rejecting `0.0.0.0/0` and overlaps with `wg0` or other peers) and `group_ids?: string[]`. Active `routed_subnets` are synced to WireGuard `AllowedIPs`, kernel routing table (`proto 199`), and `nftables` interval ACL sets.

### Interface Outbound NAT & Forwarding
- `GET /api/v1/interface`, `PUT /api/v1/interface`, `POST /api/v1/interface/rebuild` add:
  - Response fields: `nat_enabled`, `nat_egress_interface`, `detected_egress_interface`, `available_egress_interfaces`, `nat_active`, `ip_forward_enabled`, `active_routed_subnets`.
  - Optional request fields on `PUT` / `POST /rebuild`: `nat_enabled?: boolean`, `nat_egress_interface?: string`, `enable_ip_forward?: boolean`.

### Group-Aware ACLs & Firewall Drop Audit
- `POST /api/v1/acls` accepts either `{ src_type: "peer" | "group", src_id, dst_type: "peer" | "group", dst_id, proto, dst_port, bidirectional, remark }` or legacy `{ src_peer_id, dst_peer_id, ... }`. Intra-group rules (`group A -> group A`) are permitted and exclude self-pairs.
- `GET /api/v1/acls/drops` (`?proto=all|TCP|UDP|ICMP&q=...&limit=...&offset=...`) -> `{ items: FirewallDropView[], total, counter: { packets, bytes }, logging_active }`.
- `DELETE /api/v1/acls/drops` -> `204 No Content` (clears persisted drop events and writes audit log).

---

## Phase 5 Additions (Admin TOTP 2FA, One-Time Share Links, Peer Traffic Quotas, Bandwidth Rate Limits)

### Admin Two-Factor Authentication (TOTP)
- `GET /api/v1/auth/status` includes `totp_enabled: boolean` (only `true` when authenticated as admin with 2FA enabled; `false` when unauthenticated).
- `POST /api/v1/auth/login` accepts optional `totp_code`. When 2FA is enabled and `totp_code` is omitted, returns `401 TOTP_REQUIRED`; accepts either a 6-digit RFC 6238 TOTP code or a single-use `XXXX-XXXX` recovery code (invalid code returns `401 INVALID_TOTP_CODE`).
- `POST /api/v1/auth/totp/setup` -> `{ secret, otpauth_uri }`
- `POST /api/v1/auth/totp/enable` `{ code }` -> `{ recovery_codes }` (8 single-use codes; revokes other sessions)
- `POST /api/v1/auth/totp/disable` `{ password, code }` -> `204 No Content`

### One-Time Burn-after-Reading Share Links
- `POST /api/v1/peers/:id/share-link` `{ client_config, ttl_secs? (60..=86400, default 900), passcode? }` -> `201 { token, expires_at, requires_passcode }` (stored exclusively in RAM; never written to SQLite).
- `GET /api/v1/share/:token` (public) -> `200 { peer_id, peer_alias, tunnel_ip, expires_at, requires_passcode }` (preview-safe; does not consume).
- `POST /api/v1/share/:token/claim` (public) `{ passcode? }` -> `200 { peer_id, peer_alias, tunnel_ip, client_config }` (atomically removes token on claim, or burns after 5 invalid passcodes).

### Peer Traffic Quotas & `tc` Rate Limits
- `PeerWithRuntime` adds `quota_bytes`, `quota_used_bytes`, `quota_exceeded`, `quota_exceeded_at`, `rate_limit_down_kbps`, `rate_limit_up_kbps`.
- `POST /api/v1/peers` & `PATCH /api/v1/peers/:id` accept optional `quota_bytes` (`0` = unlimited), `rate_limit_down_kbps` / `rate_limit_up_kbps` (`0` = unlimited, or `64..=10000000`), and `PATCH` accepts `reset_quota: true` (resets baseline without erasing lifetime traffic counters).
- Background sweep automatically disables quota-exceeded peers, removes them from `wg0`, and re-syncs routes, `tc` limits, and `nftables`.
