//! Tenants — the account/ownership unit.
//!
//! A tenant owns its users (see `users`) and carries the **authorization** feature grants plus any
//! deployment-defined custom fields. This module owns the `Tenant` entity, its persistence
//! (`repository`) and routes (`service`). CRM/licensing/billing is intentionally out of scope —
//! anything a deployment needs beyond identity lives in custom fields.

pub mod repository;
pub mod service;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use wasabi::jiff::Timestamp;

/// A tenant as stored in DynamoDB.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Tenant {
    /// Primary key — 32-char generated id.
    pub tenant_id: String,
    /// Optimistic-concurrency counter — every write requires the last-read value and bumps it, so
    /// concurrent updates can never clobber each other from a stale read.
    #[serde(default)]
    pub version: u64,
    /// Granted **authorization** features (namespaced `feature:*`) — the flat set the permission
    /// game reads (see `docs/PERMISSIONS.md`).
    #[serde(default)]
    pub features: Vec<String>,
    /// Values for the config-defined custom tenant fields.
    #[serde(default)]
    pub custom_fields: BTreeMap<String, Value>,
    /// Per-tenant limit values, keyed by the config-defined limit code (see `docs/LIMITS.md`). The
    /// definitions live in the config; the runtime counters in the `limits` repository.
    #[serde(default)]
    pub limits: BTreeMap<String, crate::config::LimitSettings>,
    /// Display name.
    pub name: String,
    /// URL-friendly handle derived from the name (a display convenience; not enforced unique).
    pub slug: String,
    /// RFC 3339 creation timestamp.
    #[serde(with = "crate::time::rfc3339")]
    pub created: Timestamp,
    /// RFC 3339 timestamp of the last update.
    #[serde(with = "crate::time::rfc3339")]
    pub last_updated: Timestamp,
    /// RFC 3339 timestamp of the last token activity scoped to this tenant — bumped on a user-token
    /// refresh and on an api-key/PAT exchange. `None` until first activity.
    #[serde(default, with = "crate::time::rfc3339_option")]
    pub last_active: Option<Timestamp>,
    /// Range key of the listing GSI: `last_active` when present, else `created`. Initialised to
    /// `created` and bumped on every activity, so a `scan_index_forward(false)` query returns active
    /// tenants first and keeps inactive ones stably ordered by creation. Defaults to the epoch for
    /// records written before this field existed.
    #[serde(default = "epoch", with = "crate::time::rfc3339")]
    pub last_active_or_created: Timestamp,
    /// User id that created this tenant (audit; not surfaced in the UI yet). `None` for the
    /// system/auto-init tenant.
    #[serde(default)]
    pub created_by: Option<String>,
    /// User id of the last change (name / custom fields / features) to this tenant (audit; not
    /// surfaced in the UI yet).
    #[serde(default)]
    pub last_changed_by: Option<String>,
}

/// The Unix epoch — the `last_active_or_created` fallback for records predating the field.
fn epoch() -> Timestamp {
    Timestamp::UNIX_EPOCH
}

/// Derives a URL-friendly slug from a display name: lowercase, non-alphanumerics collapsed to
/// single hyphens, trimmed. Falls back to `"tenant"` if nothing usable remains.
pub fn slugify(name: &str) -> String {
    let mut slug = String::with_capacity(name.len());
    let mut last_was_dash = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_was_dash = false;
        } else if !last_was_dash {
            slug.push('-');
            last_was_dash = true;
        }
    }
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "tenant".to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_timestamps_keep_their_shape() {
        // Stored records carry fractions padded to 0/3/6/9 digits; a read-modify-write must put
        // the very same strings back.
        let stored = serde_json::json!({
            "tenantId": "t1",
            "version": 3,
            "features": [],
            "customFields": {},
            "limits": {},
            "name": "Acme",
            "slug": "acme",
            "created": "2025-01-05T10:00:00.120Z",
            "lastUpdated": "2025-01-05T10:00:01Z",
            "lastActive": "2025-01-05T10:00:02.123456Z",
            "lastActiveOrCreated": "2025-01-05T10:00:02.123456Z",
            "createdBy": null,
            "lastChangedBy": null
        });
        let tenant: Tenant = serde_json::from_value(stored.clone()).unwrap();
        assert_eq!(serde_json::to_value(&tenant).unwrap(), stored);
    }

    #[test]
    fn slugify_normalizes() {
        assert_eq!(slugify("Acme Inc."), "acme-inc");
        assert_eq!(slugify("  Hello   World  "), "hello-world");
        assert_eq!(slugify("!!!"), "tenant");
    }
}
