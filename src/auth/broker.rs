//! Token brokering: resolve a target API (audience), check eligibility, project permissions, apply
//! the claim mapping, and mint an access token. Shared by login, `/auth/refresh` (which picks its
//! own target API), and API-key exchange. See `docs/AUDIENCES.md`.

use crate::auth::tokens::{AccessTokenClaims, TokenIssuer};
use crate::config::Config;
use crate::constants::{
    HMAC_PAT_MARKER, PASSKEY_MARKER, PAT_MARKER, SYSTEM_TENANT_MARKER, SYSTEM_TENANT_MEMBER_MARKER,
    TOTP_MARKER, TWO_FACTOR_MARKER,
};
use serde_json::json;
use std::collections::BTreeMap;
use warp::http::StatusCode;
use wasabi::web::auth::CLAIM_LOCALE;
use wasabi::{client_bail, status_bail};

/// Reads the auth-strength (`amr`) claim off a caller's access token → `(passkey, totp)`, so a
/// re-mint that has no session context (exchange / switch-tenant) can carry forward the second
/// factors the original login established.
pub fn auth_strength(caller: &wasabi::web::auth::user::User) -> (bool, bool) {
    let amr = caller.claim("amr").and_then(|value| value.as_array());
    let has = |method: &str| {
        amr.is_some_and(|entries| entries.iter().any(|entry| entry.as_str() == Some(method)))
    };
    (has("passkey"), has("totp"))
}

/// Everything needed to mint a token for a principal (user, PAT, or M2M key) against a target API.
/// How a personal access token proved possession at the exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatProof {
    /// The raw secret was presented (Mode 1).
    Secret,
    /// An HMAC over the hour bucket was presented; the secret never left the client (Mode 2).
    Hmac,
}

impl PatProof {
    /// The synthetic markers this proof adds to the subject set.
    pub fn markers(self) -> &'static [&'static str] {
        match self {
            PatProof::Secret => &[PAT_MARKER],
            PatProof::Hmac => &[PAT_MARKER, HMAC_PAT_MARKER],
        }
    }
}

pub struct MintParams<'a> {
    /// Target API code in the config `apis` catalog.
    pub api_code: &'a str,
    /// `sub` (user id or key id).
    pub subject: &'a str,
    pub tenant_id: &'a str,
    pub token_version: u32,
    /// The principal's **namespaced subject labels** — a user/PAT's `role:*` (already intersected
    /// for a restricted PAT) or an M2M key's `scope:*`.
    pub subjects: &'a [String],
    /// The tenant's granted features (namespaced `feature:*`).
    pub features: &'a [String],
    /// Whether the tenant this token acts in is the configured system tenant (adds
    /// `is:system-tenant`).
    pub system_tenant: bool,
    /// The language for this token, already resolved (BCP-47).
    ///
    /// Resolved by the caller, not here, because only the caller has the inputs: a session knows
    /// the user's profile *and* the request's `Accept-Language`, a key exchange knows what the
    /// relaying service asked for.
    ///
    /// Always *resolved*. Emitted as the standard `locale` claim when the **user** has an explicit
    /// profile language (see the mint flow), or when the target API maps `$user.locale`; a user on
    /// "automatic" is left claim-less so the authenticator negotiates per request.
    pub locale: &'a str,
    /// Whether the principal's **home** tenant is the system tenant (adds
    /// `is:system-tenant-member`). Unlike [`Self::system_tenant`] this survives a tenant switch:
    /// it says who the principal is, not where they are working.
    pub system_tenant_member: bool,
    /// Whether the session authenticated with a passkey (adds `is:passkey` + `is:2fa`).
    pub passkey: bool,
    /// Whether the session authenticated with a TOTP second factor (adds `is:totp` + `is:2fa`).
    pub totp: bool,
    /// Set when the token is exchanged from a personal access token (adds `is:pat`, plus
    /// `is:hmac-pat` for the signed form).
    pub pat: Option<PatProof>,
    /// The user principal, when the token acts as a user (`None` for an M2M service key). Source of
    /// the `$user.*` claim references and the composed display names.
    pub user: Option<&'a crate::users::User>,
    /// Contact store, consulted **only** when the target API's claim mapping references
    /// `$user.email` — so a deployment that does not want an address in its tokens pays nothing for
    /// the option, and every other login stays one read lighter.
    pub contacts: &'a dyn crate::contacts::repository::ContactRepository,
    /// The token's tenant record, when available. Source of the `$tenant.name`/`slug`/`custom.*`
    /// claim references (`$tenant.id`/`features` come from `tenant_id`/`features` regardless).
    pub tenant: Option<&'a crate::tenants::Tenant>,
    /// Extra `kind` claim (e.g. `"api_key"`), if any.
    pub kind: Option<&'a str>,
    pub access_ttl_secs: i64,
}

/// Mints an access token for the target API: build the subject set → ordered permission
/// accumulate + eligibility → claim mapping. Returns `(access_token, exp)`. Unknown API → client
/// error; ineligibility → 403.
pub async fn mint_for_api(
    tokens: &TokenIssuer,
    config: &Config,
    params: MintParams<'_>,
) -> anyhow::Result<(String, i64)> {
    let api = match config.find_api(params.api_code) {
        Some(api) => api,
        None => client_bail!("Unknown API '{}'", params.api_code),
    };

    // Subject set S = principal's role:*/scope:* ∪ tenant feature:* ∪ synthetic is:*.
    let mut subject_set: Vec<String> = params.subjects.to_vec();
    subject_set.extend(params.features.iter().cloned());
    if params.system_tenant {
        subject_set.push(SYSTEM_TENANT_MARKER.to_owned());
    }
    if params.system_tenant_member {
        subject_set.push(SYSTEM_TENANT_MEMBER_MARKER.to_owned());
    }
    // Authentication-strength markers reflecting how *this* session was authenticated, so permission
    // rules / API eligibility can require a second factor (e.g. `when: "is:2fa"`).
    if params.passkey {
        subject_set.push(PASSKEY_MARKER.to_owned());
    }
    if params.totp {
        subject_set.push(TOTP_MARKER.to_owned());
    }
    if params.passkey || params.totp {
        subject_set.push(TWO_FACTOR_MARKER.to_owned());
    }
    if let Some(proof) = params.pat {
        subject_set.extend(proof.markers().iter().map(|marker| (*marker).to_owned()));
    }
    let permissions = match api.resolve(&subject_set) {
        Some(permissions) => permissions,
        None => status_bail!(
            StatusCode::FORBIDDEN,
            "Not eligible for API '{}'",
            params.api_code
        ),
    };

    // The one claim that costs a read, so it is only paid for when something asks. Preference first
    // when it is confirmed, else the single confirmed address — the same rule notifications use,
    // because "which address is *the* one" must not have two answers.
    let email = match (api.wants_user_email(), params.user) {
        (true, Some(user)) => {
            let confirmed: Vec<String> = params
                .contacts
                .list_contacts(&user.user_id)
                .await?
                .into_iter()
                .filter(|contact| contact.verified)
                .map(|contact| contact.address)
                .collect();
            match user.preferred_contact.as_deref() {
                Some(preferred) if confirmed.iter().any(|a| a == preferred) => {
                    Some(preferred.to_owned())
                }
                _ => match confirmed.as_slice() {
                    [only] => Some(only.clone()),
                    _ => None,
                },
            }
        }
        _ => None,
    };

    // Assemble the claim context once, then let the config-driven mapping resolve `$…` references
    // against it (the single interpretation point lives in `config::resolve_claim_source`).
    let display_names = match params.user {
        Some(user) => user.display_names(&config.default_locale),
        None => crate::users::DisplayNames::default(),
    };
    let empty_fields = BTreeMap::new();
    let ctx = crate::config::ClaimContext {
        user_id: params.subject,
        username: params.user.map_or("", |user| user.username.as_str()),
        email: email.as_deref(),
        display_names: &display_names,
        title: params.user.and_then(|user| user.title.as_deref()),
        salutation: params.user.map_or("", |user| user.salutation.code()),
        // Resolved here so every consumer of the claim sees one answer, not a preference plus a
        // fallback rule they each have to reimplement.
        locale: params.locale,
        firstname: params.user.and_then(|user| user.firstname.as_deref()),
        lastname: params.user.and_then(|user| user.lastname.as_deref()),
        roles: params.user.map_or(&[][..], |user| user.roles.as_slice()),
        user_custom: params
            .user
            .map_or(&empty_fields, |user| &user.custom_fields),
        tenant_id: params.tenant_id,
        tenant_name: params.tenant.map_or("", |tenant| tenant.name.as_str()),
        tenant_slug: params.tenant.map_or("", |tenant| tenant.slug.as_str()),
        tenant_features: params.features,
        tenant_custom: params
            .tenant
            .map_or(&empty_fields, |tenant| &tenant.custom_fields),
    };
    let mut extra = api.build_claims(&ctx);
    apply_user_locale_claim(&mut extra, params.user);
    if let Some(kind) = params.kind {
        let _ = extra.insert("kind".to_owned(), json!(kind));
    }
    // Record the second factors used (`amr`) so a downstream re-mint (exchange / switch-tenant) can
    // carry the auth-strength markers forward — see [`auth_strength`].
    let mut amr: Vec<&str> = Vec::new();
    if params.passkey {
        amr.push("passkey");
    }
    if params.totp {
        amr.push("totp");
    }
    if !amr.is_empty() {
        let _ = extra.insert("amr".to_owned(), json!(amr));
    }

    tokens
        .issue_access_token(
            &AccessTokenClaims {
                subject: params.subject,
                tenant: Some(params.tenant_id),
                audience: Some(&api.audience),
                permissions: &permissions,
                token_version: params.token_version,
                extra: &extra,
            },
            params.access_ttl_secs,
        )
        .await
}

/// Ensures the token carries the standard OIDC `locale` claim for a user who has **chosen** a
/// language, so their stated preference rides in the token — honoured by every downstream service
/// and by umami's own re-reads without a second lookup, and not overridable by a mismatched
/// browser.
///
/// A user on "automatic" (no profile locale) is deliberately left claim-less, so the authenticator
/// negotiates the language from each request's `Accept-Language` rather than freezing a login-time
/// guess into the token — and an M2M key (no user) likewise. A config that maps `locale` itself
/// already put it in `extra` and wins; this only fills the gap the default config leaves.
fn apply_user_locale_claim(
    extra: &mut BTreeMap<String, serde_json::Value>,
    user: Option<&crate::users::User>,
) {
    if let Some(locale) = user.and_then(|user| user.locale.as_deref()) {
        let _ = extra
            .entry(CLAIM_LOCALE.to_owned())
            .or_insert_with(|| json!(locale));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use wasabi::jiff::Timestamp;

    /// A minimal user carrying just the locale under test.
    fn user_with_locale(locale: Option<&str>) -> crate::users::User {
        let now = Timestamp::now();
        crate::users::User {
            user_id: "u1".to_owned(),
            tenant_id: "t1".to_owned(),
            roles: Vec::new(),
            username: "jo".to_owned(),
            title: None,
            locale: locale.map(str::to_owned),
            salutation: crate::users::Salutation::Unspecified,
            firstname: None,
            lastname: None,
            password_hash: None,
            locked: false,
            token_version: 1,
            totp_secret: None,
            totp_pending: None,
            custom_fields: Default::default(),
            created: now,
            last_updated: now,
            last_seen: None,
            last_active_or_created: now,
            last_password_reset: None,
            last_password_change: None,
            has_passkey: false,
            created_by: None,
            last_changed_by: None,
            preferred_contact: None,
            notification_choices: Default::default(),
        }
    }

    #[test]
    fn an_explicit_profile_language_becomes_the_locale_claim() {
        let mut extra = BTreeMap::new();
        apply_user_locale_claim(&mut extra, Some(&user_with_locale(Some("de"))));
        assert_eq!(extra.get(CLAIM_LOCALE), Some(&json!("de")));
    }

    #[test]
    fn automatic_leaves_the_claim_absent_for_the_authenticator_to_negotiate() {
        let mut extra = BTreeMap::new();
        apply_user_locale_claim(&mut extra, Some(&user_with_locale(None)));
        assert!(!extra.contains_key(CLAIM_LOCALE));
    }

    #[test]
    fn an_m2m_key_gets_no_user_locale_claim() {
        let mut extra = BTreeMap::new();
        apply_user_locale_claim(&mut extra, None);
        assert!(!extra.contains_key(CLAIM_LOCALE));
    }

    #[test]
    fn a_config_mapped_locale_wins_over_the_profile() {
        // The deployment deliberately mapped `locale` to something of its own — do not clobber it.
        let mut extra: BTreeMap<String, Value> = BTreeMap::new();
        let _ = extra.insert(CLAIM_LOCALE.to_owned(), json!("fr"));
        apply_user_locale_claim(&mut extra, Some(&user_with_locale(Some("de"))));
        assert_eq!(extra.get(CLAIM_LOCALE), Some(&json!("fr")));
    }
}
