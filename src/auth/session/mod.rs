//! Server-side sessions backing the refresh-cookie flow.
//!
//! One `sessions` row per active login (device/browser). The refresh cookie carries
//! `"<sessionId>.<refreshSecret>"`; only the SHA-256 hash of the secret is stored, and refresh
//! rotates the secret. `expiresAt` bounds the session in code; a numeric `ttl` attribute is
//! written, and `create_table_with_ttl` enables the table TTL at boot, so DynamoDB self-cleans
//! expired rows.

pub mod repository;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use wasabi::jiff::Timestamp;

/// Number of random bytes in a refresh secret (256 bits of entropy).
const REFRESH_SECRET_BYTES: usize = 32;

/// A persisted login session.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    /// Primary key — the id carried (in plaintext) by the refresh cookie.
    pub session_id: String,
    /// The user this session authenticates.
    pub user_id: String,
    /// Tenant the session is currently scoped to (drives the token's `tenant` claim). A user belongs
    /// to exactly one tenant, so this is their home tenant; `None` only for a tenant-less user.
    pub active_tenant_id: Option<String>,
    /// SHA-256 (base64url) of the current refresh secret. The secret itself is never stored.
    pub refresh_hash: String,
    /// The immediately-previous refresh hash, kept briefly after a rotation so a racing/retried
    /// refresh presenting the just-rotated-out secret is honored (grace) instead of mistaken for
    /// token theft. `None` before the first rotation.
    #[serde(default)]
    pub prev_refresh_hash: Option<String>,
    /// Deadline until which `prev_refresh_hash` is accepted. `None` = no grace window active.
    #[serde(default, with = "crate::time::rfc3339_option")]
    pub prev_refresh_expires_at: Option<Timestamp>,
    /// Snapshot of `user.tokenVersion` at issue; a global bump invalidates this session at refresh.
    pub token_version_at_issue: u32,
    /// Whether this session authenticated with a passkey — re-applied as `is:passkey`/`is:2fa` on
    /// every refresh so the auth-strength markers survive token rotation.
    #[serde(default)]
    pub mfa_passkey: bool,
    /// Whether this session authenticated with a TOTP second factor (re-applied as `is:totp`/`is:2fa`).
    #[serde(default)]
    pub mfa_totp: bool,
    /// Optional best-effort device metadata for a future device list.
    pub user_agent: Option<String>,
    /// Best-effort client IP captured at creation.
    pub ip: Option<String>,
    /// RFC 3339 creation timestamp.
    #[serde(with = "crate::time::rfc3339")]
    pub created: Timestamp,
    /// Updated on every successful refresh.
    #[serde(with = "crate::time::rfc3339")]
    pub last_seen: Timestamp,
    /// Absolute expiry; refresh past this fails.
    #[serde(with = "crate::time::rfc3339")]
    pub expires_at: Timestamp,
    /// Epoch-seconds mirror of `expires_at` for the table's DynamoDB TTL.
    pub ttl: i64,
}

impl Session {
    /// Returns `true` if the session's absolute expiry has passed.
    pub fn is_expired(&self, now: Timestamp) -> bool {
        now >= self.expires_at
    }
}

/// Generates a high-entropy refresh secret (base64url, no padding).
pub fn generate_refresh_secret() -> String {
    let mut bytes = [0u8; REFRESH_SECRET_BYTES];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Hashes a refresh secret for storage (SHA-256, base64url).
pub fn hash_refresh_secret(secret: &str) -> String {
    let digest = Sha256::digest(secret.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Constant-time check of a candidate secret against a stored hash.
pub fn verify_refresh_secret(secret: &str, stored_hash: &str) -> bool {
    let computed = hash_refresh_secret(secret);
    computed.as_bytes().ct_eq(stored_hash.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_hash_is_base64url_sha256() {
        // Stored hashes must keep verifying, so the encoding is pinned to a known vector.
        assert_eq!(
            hash_refresh_secret("abc"),
            "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"
        );
    }

    #[test]
    fn refresh_secret_roundtrips_and_rejects_tampering() {
        let secret = generate_refresh_secret();
        let hash = hash_refresh_secret(&secret);
        assert!(verify_refresh_secret(&secret, &hash));
        assert!(!verify_refresh_secret("tampered", &hash));
    }

    #[test]
    fn distinct_secrets_have_distinct_hashes() {
        let a = generate_refresh_secret();
        let b = generate_refresh_secret();
        assert_ne!(a, b);
        assert_ne!(hash_refresh_secret(&a), hash_refresh_secret(&b));
    }
}
