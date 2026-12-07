# WGScope

WGScope is a single-binary Rust + eBPF WireGuard control plane and traffic observability platform built for a Linux server (Ubuntu 24.04+, kernel 6.8+) running a `wg0` interface in a Hub-and-Spoke topology — with **zero custom client agent required** (standard WireGuard desktop/mobile clients work out of the box).

## Features

### WireGuard Lifecycle & Subnet Routing
- **Hot Netlink Management**: Uses `defguard_wireguard_rs` for hot peer add/update/remove without restarting `wg0`, while maintaining `0600` `/etc/wireguard/wg0.conf` backups and a redacted server config preview.
- **Boot Reconciliation**: Automatically restores `wg0` state, enabled peers, kernel subnet routes, `tc` rate limits, and `nftables` rules on daemon startup after host reboots.
- **IPAM & Advertised Subnet Inheritance**: Automatic `/32` tunnel IP allocation, non-overlapping Subnet Router (`routed_subnets`) synced to WireGuard `AllowedIPs`, kernel routes (`dev wg0 proto 199`), and `nftables` interval sets.
- **Zero-Touch Subnet Propagation**: New peers and key rotations automatically merge active advertised subnets from other enabled peers into `client_allowed_ips` (unless overridden or set to full-tunnel `0.0.0.0/0`). Split-tunnel peers missing active subnets show a subtle `Missing N subnet(s)` drift badge.
- **Outbound NAT & Forwarding**: Optional `nftables` `postrouting` masquerade for VPN egress traffic (with auto-detected default route egress interface) and direct kernel `ip_forward` control.

### Firewall & Zero-Trust Policy (`table inet wgscope`)
- **Non-Intrusive Isolation**: Dedicated `table inet wgscope` enforces default client-to-client isolation on `wg0` without modifying host Docker, UFW, or `iptables` chains.
- **Peer & Peer-Group L3/L4 ACLs**: Many-to-many `peer_groups` plus unified `peer | group -> peer | group` whitelist rules (including intra-group mesh) supporting `any`, `icmp`, `tcp`, and `udp` (all ports or specific destination port), dynamically expanded into `nftables` `flags interval` sets.
- **Firewall Drop Audit (`WGSCOPE_DROP`)**: Named kernel counter `counter acl_drops` + rate-limited kernel drop logging ingested via `journalctl -k` into SQLite, complete with search/protocol filters and one-click **`Allow Rule`** prefill.

### eBPF Observability & Traffic Topology
- **Kernel-Level Flow Collector (`aya` `tcx`)**: Attaches `wgscope_ingress` and `wgscope_egress` eBPF programs on `wg0` to capture 5-tuple flow telemetry (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `proto`, bytes, packets) with configurable retention and time-series aggregation in SQLite WAL.
- **Historical IP-to-Alias Snapshots**: Preserves peer/LAN alias labels (`ip_aliases`) inside flow records even after peers or aliases change.
- **Interactive Traffic Topology Map**: Dedicated radial hub-and-spoke flow visualization with inspector panel, protocol highlights, and direct drill-down into filtered flow logs.
- **Lifetime Traffic Persistence**: Monotonic per-peer RX/TX accumulators survive WireGuard peer restarts, key rotations, and host reboots.

### Peer Governance (Expiry, Quotas & Bandwidth Limits)
- **Scheduled Expiration**: Per-peer `expires_at` presets (`24h`, `7d`, `30d`, or custom UTC/local datetime) with background auto-revocation from `wg0`.
- **Traffic Quotas**: Optional per-peer `quota_bytes` limits enforced in the background; exceeded peers are automatically disabled and revoked from `wg0`, with one-click `Reset Quota Usage` (resets the quota baseline without erasing lifetime RX/TX counters).
- **Bidirectional `tc` Rate Limiting**: Per-peer download shaping (`wg0` root HTB + `u32`) and upload policing (`clsact` ingress `pref 500` `police`) — preserves the `clsact` qdisc so eBPF `tcx` telemetry stays undisturbed.

### Security, Provisioning & UI
- **Admin Auth + RFC 6238 TOTP 2FA**: Single admin account with Argon2id password hashing, HttpOnly `SameSite=Lax` session cookies, optional TOTP 2FA (QR setup + 8 single-use recovery codes), and full action audit logs (`audit_logs`).
- **Memory-Only Key Provisioning**: Client X25519 private keys are generated in memory during peer creation or key rotation, returned **once**, rendered locally in the browser as a QR code / `.conf` download, and **never persisted** in SQLite.
- **One-Time Burn-after-Reading Share Links**: Generate ephemeral RAM-only `/share/:token` links with configurable TTL (`5m`–`24h`) and optional passcode (auto-burned after 5 failed attempts or immediately upon first claim).
- **Adaptive Theme UI**: Dark / Light / System theme switcher built with React, TypeScript, and Tailwind CSS, embedded directly into the Rust binary via `rust-embed`.

## Repository Layout

- `crates/wgscoped/`: Axum API daemon, SQLite WAL migrations (`migrations/`), Netlink WireGuard & `tc` drivers, `nftables` policy compiler, `aya` eBPF loader, TOTP/share-link stores, and integration tests (`tests/api_integration.rs`).
- `crates/wgscope-ebpf/`: `#![no_std]` eBPF `tcx` classifier crate capturing `wg0` packet flows.
- `crates/wgscope-common/`: Shared ABI definitions between userspace (`wgscoped`) and kernel (`wgscope-ebpf`).
- `web/`: Vite+ (`vp`), React 19, TypeScript, and Tailwind CSS v4 frontend SPA compiled into `web/dist`.
- `deploy/wgscoped.service`: Hardened systemd service unit (`CAP_NET_ADMIN CAP_BPF CAP_PERFMON`, `LimitMEMLOCK=infinity`).
- `docs/api-contract.md`: Full HTTP API specification.

## Local Development (`--mock` mode)

On macOS or non-privileged environments, run `wgscoped` in `--mock` mode (uses in-memory mock WireGuard, `nftables`, and flow collector drivers):

```bash
# Install dependencies, type-check, and build embedded SPA assets
cd web && vp install && vp check && vp build && cd ..

# Run backend with embedded SPA in mock mode
cargo run -p wgscoped -- serve --mock --listen 127.0.0.1:8080 --db ./wgscope-dev.db
```

Or run the frontend dev server alongside the backend:

```bash
# Terminal 1: Backend API
cargo run -p wgscoped -- serve --mock --listen 127.0.0.1:8080 --db ./wgscope-dev.db

# Terminal 2: Frontend dev server (proxies /api -> 127.0.0.1:8080)
cd web && vp dev
```

## Ubuntu 24.04+ Production Deployment

1. Build frontend assets (`cd web && vp build && cd ..`) and compile the Linux release binary with eBPF support:
   ```bash
   cargo build --release --features ebpf
   ```
2. Install the binary to `/usr/local/bin/wgscoped`.
3. Install `deploy/wgscoped.service` to `/etc/systemd/system/wgscoped.service`, then enable and start it:
   ```bash
   systemctl daemon-reload
   systemctl enable --now wgscoped
   ```
4. Ensure `nftables` and `iproute2` (`ip`, `tc`) are installed. `wg0`, `ip_forward`, kernel routes, `tc` limits, and `nftables` rules are managed and reconciled automatically by `wgscoped`.
5. Access the Web UI securely via SSH port forwarding (or an authenticated TLS reverse proxy with `--secure-cookie`):
   ```bash
   ssh -L 8080:127.0.0.1:8080 root@your-server
   ```
   Then open `http://127.0.0.1:8080` in your browser.

## CLI Reference

```bash
# Start daemon
wgscoped serve \
  --listen 127.0.0.1:8080 \
  --db /var/lib/wgscope/wgscope.db \
  --wg-conf /etc/wireguard/wg0.conf \
  --flow-retention-days 30 \
  --flow-flush-interval-secs 10 \
  --peer-expiry-check-secs 30

# Emergency admin password reset / bootstrap
wgscoped reset-password \
  --db /var/lib/wgscope/wgscope.db \
  --username admin \
  --password "new-strong-password"
```

Pass `--mock` to `serve` for local development without kernel WireGuard/nftables/eBPF, and `--secure-cookie` when terminating HTTPS in front of `wgscoped`.

## Implemented Phases

- **Phase 1**: Core `wg0` lifecycle, IPAM, Argon2id admin auth, Netlink hot-reloads, `wg0.conf` backup/preview, `nftables` client isolation, and audit logs.
- **Phase 2**: eBPF (`tcx`) 5-tuple flow telemetry, IP alias snapshots, interactive Peer-to-Peer ACLs, and flow analytics.
- **Phase 3**: Boot reconciliation, L3/L4 protocol/port ACLs, Peer expiration auto-revocation, lifetime traffic persistence, radial topology map, and Dark/Light/System theme UI.
- **Phase 4**: Peer Groups & Group-level ACLs, Subnet Router (`routed_subnets` + kernel `proto 199` routes), Outbound NAT masquerade, and `WGSCOPE_DROP` firewall drop audit with one-click `Allow Rule`.
- **Phase 5**: Admin TOTP 2FA with recovery codes, RAM-only burn-after-reading share links (`/share/:token`), Peer traffic quotas with non-destructive reset, bidirectional `tc` bandwidth rate limiting, and client config drift hints.
