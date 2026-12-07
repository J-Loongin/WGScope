# WGScope

WGScope is a single-binary WireGuard management and observability tool designed for a single public Linux server (Ubuntu 24.04+, kernel 6.8+) running a single `wg0` interface in a Hub-and-Spoke topology.

## Architecture

- **Single Binary (`wgscoped`)**: Rust backend (`axum`, `tokio`, `sqlx` SQLite WAL, `argon2`, `x25519-dalek`, `rust-embed`) embedding the compiled frontend SPA from `web/dist`.
- **Modern Frontend (`web/`)**: Vite+ (`vp`), React, TypeScript, Tailwind CSS, Lucide icons, and client-side QR generation.
- **Hot WireGuard Control**: Uses Linux Netlink (`defguard_wireguard_rs`) for hot peer updates without restarting `wg0`, while maintaining `/etc/wireguard/wg0.conf` backups.
- **Default Client Isolation**: Dedicated `nftables` table (`table inet wgscope`) blocks client-to-client forwarding on `wg0` by default without interfering with Docker or UFW rules.
- **Security Model**:
  - Listens on `127.0.0.1:8080` by default (accessed via SSH tunnel).
  - Single admin account with Argon2id password hashing and HttpOnly session cookies.
  - Client private keys are generated in memory during peer creation or key rotation, returned **once** in the response, and **never stored** in SQLite.

## Roadmap

- **Phase 1 (Current)**: Peer lifecycle management (alias + IP identity, automatic key/PSK generation, `.conf` & QR code provisioning, Netlink hot-reloads, `wg0` rebuild with backup, `nftables` client isolation, audit logging).
- **Phase 2 (Planned)**: eBPF (`tc` ingress/egress on `wg0` via `aya`) fine-grained flow telemetry with IP-to-alias historical snapshots.

## Local Development (`--mock` mode)

On macOS or non-privileged environments, run `wgscoped` in `--mock` mode (uses in-memory mock WireGuard and nftables drivers):

```bash
# Build frontend assets
cd web && vp install && vp build && cd ..

# Run backend with embedded SPA in mock mode
cargo run -p wgscoped -- serve --mock --listen 127.0.0.1:8080 --db ./wgscope-dev.db
```

Or run the Vite+ dev server alongside the backend:

```bash
# Terminal 1: Backend
cargo run -p wgscoped -- serve --mock --listen 127.0.0.1:8080 --db ./wgscope-dev.db

# Terminal 2: Frontend dev server (proxies /api -> 127.0.0.1:8080)
cd web && vp dev
```

## Ubuntu 24.04+ Deployment

1. Build release binary on Linux (`cargo build --release`).
2. Install binary to `/usr/local/bin/wgscoped`.
3. Install `deploy/wgscoped.service` to `/etc/systemd/system/wgscoped.service`.
4. Ensure `net.ipv4.ip_forward=1` is enabled and `nftables` is available.
5. Access the UI securely via SSH port forwarding:
   ```bash
   ssh -L 8080:127.0.0.1:8080 user@your-server
   ```
   Then open `http://127.0.0.1:8080` in your browser.
