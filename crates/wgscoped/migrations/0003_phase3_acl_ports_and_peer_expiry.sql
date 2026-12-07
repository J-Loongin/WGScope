-- WGScope Phase 3 schema: peer expiry, persistent peer traffic counters, and L4 port/protocol ACLs

ALTER TABLE peers ADD COLUMN expires_at TEXT;
ALTER TABLE peers ADD COLUMN total_rx_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE peers ADD COLUMN total_tx_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE peers ADD COLUMN last_kernel_rx_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE peers ADD COLUMN last_kernel_tx_bytes INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_peers_expires_at ON peers (expires_at);

CREATE TABLE peer_acls_new (
    id TEXT PRIMARY KEY,
    src_peer_id TEXT NOT NULL REFERENCES peers(id) ON DELETE CASCADE,
    dst_peer_id TEXT NOT NULL REFERENCES peers(id) ON DELETE CASCADE,
    proto TEXT NOT NULL DEFAULT 'any',
    dst_port INTEGER,
    bidirectional INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    remark TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK (src_peer_id != dst_peer_id)
);

INSERT INTO peer_acls_new (
    id, src_peer_id, dst_peer_id, proto, dst_port, bidirectional, enabled, remark, created_at, updated_at
)
SELECT
    id, src_peer_id, dst_peer_id, 'any', NULL, bidirectional, enabled, remark, created_at, updated_at
FROM peer_acls;

DROP TABLE peer_acls;
ALTER TABLE peer_acls_new RENAME TO peer_acls;

CREATE UNIQUE INDEX IF NOT EXISTS idx_peer_acls_unique_rule
    ON peer_acls (src_peer_id, dst_peer_id, proto, COALESCE(dst_port, 0));
