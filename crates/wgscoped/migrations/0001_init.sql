-- WGScope Phase 1 initial schema

CREATE TABLE IF NOT EXISTS admin_users (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions (expires_at);

CREATE TABLE IF NOT EXISTS wg_interface (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    name TEXT NOT NULL DEFAULT 'wg0',
    configured INTEGER NOT NULL DEFAULT 0,
    listen_port INTEGER NOT NULL DEFAULT 51820,
    endpoint TEXT NOT NULL DEFAULT '',
    address_cidr TEXT NOT NULL DEFAULT '10.88.0.1/24',
    dns TEXT NOT NULL DEFAULT '',
    mtu INTEGER NOT NULL DEFAULT 1420,
    private_key TEXT NOT NULL DEFAULT '',
    public_key TEXT,
    nft_isolate_clients INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT
);

INSERT OR IGNORE INTO wg_interface (
    id, name, configured, listen_port, endpoint, address_cidr, dns, mtu, private_key, public_key, nft_isolate_clients, updated_at
) VALUES (
    1, 'wg0', 0, 51820, '', '10.88.0.1/24', '', 1420, '', NULL, 1, NULL
);

-- Critical security invariant: NO private_key column in peers table.
CREATE TABLE IF NOT EXISTS peers (
    id TEXT PRIMARY KEY,
    alias TEXT NOT NULL,
    remark TEXT NOT NULL DEFAULT '',
    tunnel_ip TEXT NOT NULL UNIQUE,
    public_key TEXT NOT NULL UNIQUE,
    preshared_key TEXT,
    client_allowed_ips TEXT NOT NULL,
    persistent_keepalive INTEGER NOT NULL DEFAULT 25,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_peers_created_at ON peers (created_at);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs (created_at);
