use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use tokio::sync::RwLock;

use crate::{db, error::AppError, totp};

const MAX_ACTIVE_SHARE_LINKS: usize = 256;
const MAX_FAILED_PASSCODE_ATTEMPTS: u8 = 5;

#[derive(Debug, Clone)]
struct ShareEntry {
    peer_id: String,
    peer_alias: String,
    tunnel_ip: String,
    client_config: String,
    passcode_hash: Option<String>,
    expires_at: DateTime<Utc>,
    failed_attempts: u8,
}

#[derive(Debug, Clone, Serialize)]
pub struct ShareMetadata {
    pub peer_id: String,
    pub peer_alias: String,
    pub tunnel_ip: String,
    pub expires_at: String,
    pub requires_passcode: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClaimedShare {
    pub peer_id: String,
    pub peer_alias: String,
    pub tunnel_ip: String,
    pub client_config: String,
}

#[derive(Debug)]
pub enum ClaimResult {
    Claimed(ClaimedShare),
    InvalidPasscode { burned: bool },
    NotFound,
}

pub struct ShareLinkStore {
    entries: RwLock<HashMap<String, ShareEntry>>,
}

impl Default for ShareLinkStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ShareLinkStore {
    pub fn new() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
        }
    }

    fn hash_token(raw_token: &str) -> String {
        hex::encode(Sha256::digest(raw_token.trim().as_bytes()))
    }

    fn hash_passcode(passcode: &str) -> String {
        hex::encode(Sha256::digest(passcode.trim().as_bytes()))
    }

    pub async fn create(
        &self,
        peer_id: String,
        peer_alias: String,
        tunnel_ip: String,
        client_config: String,
        ttl_secs: u64,
        passcode: Option<&str>,
    ) -> Result<(String, DateTime<Utc>, bool), AppError> {
        if !(60..=86_400).contains(&ttl_secs) {
            return Err(AppError::validation(
                "ttl_secs must be between 60 and 86400 seconds",
            ));
        }
        if client_config.trim().is_empty() {
            return Err(AppError::validation("client_config cannot be empty"));
        }

        let clean_passcode = passcode.map(str::trim).filter(|s| !s.is_empty());
        if let Some(code) = clean_passcode {
            if code.chars().count() < 4 || code.chars().count() > 64 {
                return Err(AppError::validation(
                    "Share link passcode must be between 4 and 64 characters",
                ));
            }
        }

        let now = db::now_utc();
        let expires_at = now + Duration::seconds(ttl_secs as i64);
        let raw_token = totp::generate_url_token();
        let token_hash = Self::hash_token(&raw_token);
        let passcode_hash = clean_passcode.map(Self::hash_passcode);
        let requires_passcode = passcode_hash.is_some();

        let mut map = self.entries.write().await;
        map.retain(|_, v| v.expires_at > now);
        if map.len() >= MAX_ACTIVE_SHARE_LINKS {
            // Evict the oldest-expiring entry when full
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }

        map.insert(
            token_hash,
            ShareEntry {
                peer_id,
                peer_alias,
                tunnel_ip,
                client_config,
                passcode_hash,
                expires_at,
                failed_attempts: 0,
            },
        );

        Ok((raw_token, expires_at, requires_passcode))
    }

    pub async fn inspect(&self, raw_token: &str) -> Option<ShareMetadata> {
        let token_hash = Self::hash_token(raw_token);
        let now = db::now_utc();

        let mut map = self.entries.write().await;
        let entry = map.get(&token_hash)?;
        if entry.expires_at <= now {
            map.remove(&token_hash);
            return None;
        }
        Some(ShareMetadata {
            peer_id: entry.peer_id.clone(),
            peer_alias: entry.peer_alias.clone(),
            tunnel_ip: entry.tunnel_ip.clone(),
            expires_at: db::format_utc(entry.expires_at),
            requires_passcode: entry.passcode_hash.is_some(),
        })
    }

    pub async fn claim(&self, raw_token: &str, passcode: Option<&str>) -> ClaimResult {
        let token_hash = Self::hash_token(raw_token);
        let now = db::now_utc();

        let mut map = self.entries.write().await;
        let Some(entry) = map.get_mut(&token_hash) else {
            return ClaimResult::NotFound;
        };
        if entry.expires_at <= now {
            map.remove(&token_hash);
            return ClaimResult::NotFound;
        }

        if let Some(expected_hash) = &entry.passcode_hash {
            let provided_hash = passcode
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(Self::hash_passcode);
            let matches = provided_hash
                .as_deref()
                .is_some_and(|h| h == expected_hash.as_str());
            if !matches {
                entry.failed_attempts = entry.failed_attempts.saturating_add(1);
                let burned = entry.failed_attempts >= MAX_FAILED_PASSCODE_ATTEMPTS;
                if burned {
                    map.remove(&token_hash);
                }
                return ClaimResult::InvalidPasscode { burned };
            }
        }

        let claimed = map
            .remove(&token_hash)
            .expect("entry present immediately prior");
        ClaimResult::Claimed(ClaimedShare {
            peer_id: claimed.peer_id,
            peer_alias: claimed.peer_alias,
            tunnel_ip: claimed.tunnel_ip,
            client_config: claimed.client_config,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn share_link_inspect_does_not_burn_and_claim_burns_once() {
        let store = ShareLinkStore::new();
        let (token, _, req_pass) = store
            .create(
                "p1".into(),
                "alice".into(),
                "10.88.0.2/32".into(),
                "[Interface]\nPrivateKey = SECRET\n".into(),
                300,
                None,
            )
            .await
            .unwrap();
        assert!(!req_pass);

        let meta1 = store.inspect(&token).await.unwrap();
        assert_eq!(meta1.peer_alias, "alice");
        let meta2 = store.inspect(&token).await.unwrap();
        assert_eq!(meta2.tunnel_ip, "10.88.0.2/32");

        match store.claim(&token, None).await {
            ClaimResult::Claimed(c) => assert!(c.client_config.contains("SECRET")),
            other => panic!("expected Claimed, got {other:?}"),
        }

        assert!(store.inspect(&token).await.is_none());
        assert!(matches!(store.claim(&token, None).await, ClaimResult::NotFound));
    }

    #[tokio::test]
    async fn share_link_passcode_and_lockout_burn() {
        let store = ShareLinkStore::new();
        let (token, _, req_pass) = store
            .create(
                "p1".into(),
                "bob".into(),
                "10.88.0.3/32".into(),
                "CFG".into(),
                300,
                Some("123456"),
            )
            .await
            .unwrap();
        assert!(req_pass);

        for i in 1..5 {
            assert!(matches!(
                store.claim(&token, Some("wrong")).await,
                ClaimResult::InvalidPasscode { burned: false }
            ));
            assert!(store.inspect(&token).await.is_some(), "attempt {i}");
        }
        // 5th failure burns the link
        assert!(matches!(
            store.claim(&token, Some("wrong")).await,
            ClaimResult::InvalidPasscode { burned: true }
        ));
        assert!(store.inspect(&token).await.is_none());
    }
}
