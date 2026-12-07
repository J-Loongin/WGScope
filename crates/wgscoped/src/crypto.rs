use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::error::AppError;

pub struct KeyPair {
    pub private_key: String,
    pub public_key: String,
}

pub fn generate_x25519_keypair() -> KeyPair {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    KeyPair {
        private_key: BASE64.encode(secret.to_bytes()),
        public_key: BASE64.encode(public.as_bytes()),
    }
}

pub fn generate_preshared_key() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    BASE64.encode(bytes)
}

pub fn hash_password(password: &str) -> Result<String, AppError> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    argon2
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| AppError::internal(format!("Failed to hash password: {e}")))
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

pub fn generate_session_token() -> (String, String) {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let raw_token = hex::encode(bytes);
    let token_hash = hash_session_token(&raw_token);
    (raw_token, token_hash)
}

pub fn hash_session_token(raw_token: &str) -> String {
    let digest = Sha256::digest(raw_token.as_bytes());
    hex::encode(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x25519_keypair_is_valid_base64_32_bytes() {
        let kp = generate_x25519_keypair();
        assert_ne!(kp.private_key, kp.public_key);
        let priv_bytes = BASE64.decode(&kp.private_key).unwrap();
        let pub_bytes = BASE64.decode(&kp.public_key).unwrap();
        assert_eq!(priv_bytes.len(), 32);
        assert_eq!(pub_bytes.len(), 32);
    }

    #[test]
    fn preshared_key_is_32_bytes_base64() {
        let psk = generate_preshared_key();
        let bytes = BASE64.decode(&psk).unwrap();
        assert_eq!(bytes.len(), 32);
    }

    #[test]
    fn argon2id_roundtrip() {
        let hash = hash_password("strongpassword123").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password("strongpassword123", &hash));
        assert!(!verify_password("wrongpassword", &hash));
    }

    #[test]
    fn session_token_hashing() {
        let (raw, hashed) = generate_session_token();
        assert_eq!(raw.len(), 64);
        assert_eq!(hashed.len(), 64);
        assert_ne!(raw, hashed);
        assert_eq!(hash_session_token(&raw), hashed);
    }
}
