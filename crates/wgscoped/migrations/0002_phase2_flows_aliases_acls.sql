-- WGScope Phase 2 schema: flow telemetry, custom IP aliases, peer-to-peer ACLs

CREATE TABLE IF NOT EXISTS flow_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bucket_start TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    src_port INTEGER NOT NULL,
    src_alias_snapshot TEXT NOT NULL DEFAULT '',
    dst_ip TEXT NOT NULL,
    dst_port INTEGER NOT NULL,
    dst_alias_snapshot TEXT NOT NULL DEFAULT '',
    proto TEXT NOT NULL,
    bytes_sent INTEGER NOT NULL DEFAULT 0,
    bytes_recv INTEGER NOT NULL DEFAULT 0,
    packets_sent INTEGER NOT NULL DEFAULT 0,
    packets_recv INTEGER NOT NULL DEFAULT 0,
    UNIQUE (bucket_start, src_ip, src_port, dst_ip, dst_port, proto)
);

CREATE INDEX IF NOT EXISTS idx_flow_records_bucket_start ON flow_records (bucket_start);
CREATE INDEX IF NOT EXISTS idx_flow_records_src_bucket ON flow_records (src_ip, bucket_start);
CREATE INDEX IF NOT EXISTS idx_flow_records_dst_bucket ON flow_records (dst_ip, bucket_start);

CREATE TABLE IF NOT EXISTS ip_aliases (
    ip TEXT PRIMARY KEY,
    alias TEXT NOT NULL,
    remark TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS peer_acls (
    id TEXT PRIMARY KEY,
    src_peer_id TEXT NOT NULL REFERENCES peers(id) ON DELETE CASCADE,
    dst_peer_id TEXT NOT NULL REFERENCES peers(id) ON DELETE CASCADE,
    bidirectional INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    remark TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK (src_peer_id != dst_peer_id),
    UNIQUE (src_peer_id, dst_peer_id)
);
