ALTER TABLE admin_users ADD COLUMN totp_secret TEXT;
ALTER TABLE admin_users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE admin_users ADD COLUMN totp_recovery_hashes TEXT NOT NULL DEFAULT '[]';
ALTER TABLE admin_users ADD COLUMN totp_pending_secret TEXT;

ALTER TABLE peers ADD COLUMN quota_bytes INTEGER;
ALTER TABLE peers ADD COLUMN quota_base_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE peers ADD COLUMN quota_exceeded_at TEXT;
ALTER TABLE peers ADD COLUMN rate_limit_down_kbps INTEGER;
ALTER TABLE peers ADD COLUMN rate_limit_up_kbps INTEGER;
