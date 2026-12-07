use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;
use sha2::{Digest, Sha256};

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const RECOVERY_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// Pure RFC 3174 SHA-1 digest (20 bytes) used exclusively for RFC 6238 TOTP HMAC-SHA1.
pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

pub fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let digest = sha1_digest(key);
        k_block[..20].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Vec::with_capacity(64 + message.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(message);
    let inner_hash = sha1_digest(&inner);

    let mut outer = Vec::with_capacity(64 + 20);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha1_digest(&outer)
}

pub fn base32_encode(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits: u8 = 0;
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1f) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1f) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

pub fn base32_decode(input: &str) -> Option<Vec<u8>> {
    let mut buffer: u32 = 0;
    let mut bits: u8 = 0;
    let mut out = Vec::new();
    for ch in input.bytes() {
        if matches!(ch, b' ' | b'-' | b'\t' | b'\r' | b'\n' | b'=') {
            continue;
        }
        let val = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a',
            b'2'..=b'7' => 26 + (ch - b'2'),
            _ => return None,
        };
        buffer = (buffer << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

pub fn generate_secret() -> String {
    let mut raw = [0u8; 20];
    rand::thread_rng().fill_bytes(&mut raw);
    base32_encode(&raw)
}

fn url_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

pub fn build_otpauth_uri(issuer: &str, account: &str, secret: &str) -> String {
    let enc_issuer = url_encode_component(issuer.trim());
    let enc_account = url_encode_component(account.trim());
    format!(
        "otpauth://totp/{enc_issuer}:{enc_account}?secret={}&issuer={enc_issuer}&algorithm=SHA1&digits=6&period=30",
        secret.trim()
    )
}

pub fn hotp_code(secret: &[u8], counter: u64) -> String {
    let mac = hmac_sha1(secret, &counter.to_be_bytes());
    let offset = (mac[19] & 0x0f) as usize;
    let binary = ((u32::from(mac[offset]) & 0x7f) << 24)
        | (u32::from(mac[offset + 1]) << 16)
        | (u32::from(mac[offset + 2]) << 8)
        | u32::from(mac[offset + 3]);
    let otp = binary % 1_000_000;
    format!("{otp:06}")
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn verify_totp(secret_b32: &str, code: &str, now_unix: u64) -> bool {
    let normalized: String = code
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if normalized.len() != 6 || !normalized.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Some(secret) = base32_decode(secret_b32) else {
        return false;
    };
    if secret.is_empty() {
        return false;
    }

    let step = now_unix / 30;
    let mut matched = false;
    for delta in [-1i64, 0, 1] {
        let candidate_step = if delta < 0 {
            step.saturating_sub((-delta) as u64)
        } else {
            step.saturating_add(delta as u64)
        };
        let expected = hotp_code(&secret, candidate_step);
        if constant_time_eq(normalized.as_bytes(), expected.as_bytes()) {
            matched = true;
        }
    }
    matched
}

pub fn generate_recovery_codes(count: usize) -> Vec<String> {
    let mut rng = rand::thread_rng();
    let mut codes = Vec::with_capacity(count);
    let mut bytes = [0u8; 8];
    for _ in 0..count {
        rng.fill_bytes(&mut bytes);
        let mut s = String::with_capacity(9);
        for (i, &b) in bytes.iter().enumerate() {
            if i == 4 {
                s.push('-');
            }
            let ch = RECOVERY_ALPHABET[(b as usize) % RECOVERY_ALPHABET.len()] as char;
            s.push(ch);
        }
        codes.push(s);
    }
    codes
}

fn normalize_recovery_code(code: &str) -> String {
    code.trim()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

pub fn hash_recovery_code(code: &str) -> String {
    let normalized = normalize_recovery_code(code);
    let digest = Sha256::digest(normalized.as_bytes());
    hex::encode(digest)
}

pub fn consume_recovery_code(hashes_json: &str, code: &str) -> Option<String> {
    let normalized = normalize_recovery_code(code);
    if normalized.len() < 6 {
        return None;
    }
    let target_hash = hash_recovery_code(&normalized);
    let mut hashes: Vec<String> = serde_json::from_str(hashes_json).unwrap_or_default();
    let idx = hashes
        .iter()
        .position(|h| constant_time_eq(h.as_bytes(), target_hash.as_bytes()))?;
    hashes.remove(idx);
    serde_json::to_string(&hashes).ok()
}

pub fn generate_url_token() -> String {
    let mut bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4226_hotp_known_vectors() {
        let secret = b"12345678901234567890";
        let expected = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (counter, exp) in expected.iter().enumerate() {
            assert_eq!(hotp_code(secret, counter as u64), *exp);
        }
    }

    #[test]
    fn rfc6238_totp_sha1_known_vectors_and_skew() {
        let secret_b32 = base32_encode(b"12345678901234567890");
        assert_eq!(secret_b32, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");

        // RFC 6238 Table 1 SHA1 test timestamps: 59 -> 287082, 1111111109 -> 081804
        assert!(verify_totp(&secret_b32, "287082", 59));
        assert!(verify_totp(&secret_b32, "081804", 1_111_111_109));
        // +/- 30s skew tolerance
        assert!(verify_totp(&secret_b32, "287082", 59 + 30));
        assert!(verify_totp(&secret_b32, "287082", 59 - 29));
        // Beyond skew
        assert!(!verify_totp(&secret_b32, "287082", 59 + 61));
        assert!(!verify_totp(&secret_b32, "000000", 59));
    }

    #[test]
    fn base32_roundtrip_handles_formatting() {
        let raw = b"wgscope-totp-secret!";
        let enc = base32_encode(raw);
        let spaced = format!("{} - {}", &enc[..8], &enc[8..]).to_lowercase();
        assert_eq!(base32_decode(&spaced).unwrap(), raw);
    }

    #[test]
    fn recovery_codes_consume_only_once() {
        let codes = generate_recovery_codes(8);
        assert_eq!(codes.len(), 8);
        let hashes: Vec<String> = codes.iter().map(|c| hash_recovery_code(c)).collect();
        let json = serde_json::to_string(&hashes).unwrap();

        let lower_no_dash = codes[2].replace('-', "").to_lowercase();
        let updated = consume_recovery_code(&json, &lower_no_dash).expect("matches once");
        assert!(consume_recovery_code(&updated, &codes[2]).is_none());
        assert!(consume_recovery_code(&updated, &codes[0]).is_some());
    }
}
