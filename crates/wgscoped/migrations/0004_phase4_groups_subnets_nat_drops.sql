-- WGScope Phase 4 schema: peer groups, group ACLs, subnet routing, outbound NAT, and firewall drop logs

ALTER TABLE wg_interface ADD COLUMN nat_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE wg_interface ADD COLUMN nat_egress_interface TEXT NOT NULL DEFAULT '';
ALTER TABLE peers ADD COLUMN routed_subnets TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS peer_groups (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS peer_group_members (
    group_id TEXT NOT NULL REFERENCES peer_groups(id) ON DELETE CASCADE,
    peer_id TEXT NOT NULL REFERENCES peers(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    PRIMARY KEY (group_id, peer_id)
);

CREATE INDEX IF NOT EXISTS idx_peer_group_members_peer_id ON peer_group_members (peer_id);

CREATE TABLE peer_acls_v4 (
    id TEXT PRIMARY KEY,
    src_type TEXT NOT NULL DEFAULT 'peer',
    src_peer_id TEXT REFERENCES peers(id) ON DELETE CASCADE,
    src_group_id TEXT REFERENCES peer_groups(id) ON DELETE CASCADE,
    dst_type TEXT NOT NULL DEFAULT 'peer',
    dst_peer_id TEXT REFERENCES peers(id) ON DELETE CASCADE,
    dst_group_id TEXT REFERENCES peer_groups(id) ON DELETE CASCADE,
    proto TEXT NOT NULL DEFAULT 'any',
    dst_port INTEGER,
    bidirectional INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    remark TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK (src_type IN ('peer', 'group')),
    CHECK (dst_type IN ('peer', 'group')),
    CHECK (
        (src_type = 'peer' AND src_peer_id IS NOT NULL AND src_group_id IS NULL) OR
        (src_type = 'group' AND src_group_id IS NOT NULL AND src_peer_id IS NULL)
    ),
    CHECK (
        (dst_type = 'peer' AND dst_peer_id IS NOT NULL AND dst_group_id IS NULL) OR
        (dst_type = 'group' AND dst_group_id IS NOT NULL AND dst_peer_id IS NULL)
    ),
    CHECK (NOT (src_type = 'peer' AND dst_type = 'peer' AND src_peer_id = dst_peer_id))
);

INSERT INTO peer_acls_v4 (
    id, src_type, src_peer_id, src_group_id, dst_type, dst_peer_id, dst_group_id,
    proto, dst_port, bidirectional, enabled, remark, created_at, updated_at
)
SELECT
    id, 'peer', src_peer_id, NULL, 'peer', dst_peer_id, NULL,
    proto, dst_port, bidirectional, enabled, remark, created_at, updated_at
FROM peer_acls;

DROP TABLE peer_acls;
ALTER TABLE peer_acls_v4 RENAME TO peer_acls;

CREATE UNIQUE INDEX IF NOT EXISTS idx_peer_acls_unique_rule_v4
    ON peer_acls (
        src_type,
        COALESCE(src_peer_id, src_group_id),
        dst_type,
        COALESCE(dst_peer_id, dst_group_id),
        proto,
        COALESCE(dst_port, 0)
    );

CREATE TABLE IF NOT EXISTS firewall_drops (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    src_port INTEGER NOT NULL DEFAULT 0,
    src_alias_snapshot TEXT NOT NULL DEFAULT '',
    dst_ip TEXT NOT NULL,
    dst_port INTEGER NOT NULL DEFAULT 0,
    dst_alias_snapshot TEXT NOT NULL DEFAULT '',
    proto TEXT NOT NULL,
    packet_len INTEGER NOT NULL DEFAULT 0,
    in_iface TEXT NOT NULL DEFAULT 'wg0',
    out_iface TEXT NOT NULL DEFAULT 'wg0',
    reason TEXT NOT NULL DEFAULT 'acl_isolation_drop',
    journal_cursor TEXT UNIQUE
);

CREATE INDEX IF NOT EXISTS idx_firewall_drops_occurred ON firewall_drops (occurred_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_firewall_drops_pair ON firewall_drops (src_ip, dst_ip);
