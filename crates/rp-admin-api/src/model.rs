//! What crosses the wire. Field names are camelCase, times RFC 3339 UTC.

use crate::extract::double_option;
use rp_mail::DkimKeyInfo;
use rp_mail::admin::{AccountInfo, AliasInfo, DirectoryFields, DirectoryUpdate, DomainInfo, Grant};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use utoipa::ToSchema;

pub fn timestamp(unix: i64) -> String {
    OffsetDateTime::from_unix_timestamp(unix)
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".into())
}

/// One role. `scope` is `*` for `server_admin` and a domain for
/// `domain_admin`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(example = json!({"role": "domain_admin", "scope": "example.org"}))]
pub struct GrantDto {
    #[schema(examples("server_admin", "domain_admin"))]
    pub role: String,
    pub scope: String,
}

impl From<&Grant> for GrantDto {
    fn from(grant: &Grant) -> Self {
        Self {
            role: grant.role.clone(),
            scope: grant.scope.clone(),
        }
    }
}

impl From<&GrantDto> for Grant {
    fn from(grant: &GrantDto) -> Self {
        Self {
            role: grant.role.clone(),
            scope: grant.scope.clone(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Me {
    pub account_id: String,
    pub username: String,
    pub display_name: String,
    pub grants: Vec<GrantDto>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Overview {
    pub version: String,
    pub uptime_seconds: u64,
    pub domains: u64,
    pub users: u64,
    pub messages: u64,
    /// Size of all stored messages, as counted against quotas.
    pub storage_bytes: u64,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(example = json!({
    "name": "example.org", "users": 12, "aliases": 3,
    "createdAt": "2026-11-27T10:00:00Z"
}))]
pub struct Domain {
    pub name: String,
    pub users: u64,
    pub aliases: u64,
    pub created_at: String,
    /// Users' OpenPGP keys are published through WKD (docs/crypto.md 6.1).
    /// Absent when the server has encryption off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wkd: Option<bool>,
}

impl From<DomainInfo> for Domain {
    fn from(info: DomainInfo) -> Self {
        Self {
            name: info.name,
            users: info.users,
            aliases: info.aliases,
            created_at: timestamp(info.created_at),
            wkd: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(example = json!({
    "type": "MX", "name": "example.org.", "value": "10 mail.example.org.",
    "purpose": "mx", "required": true
}))]
pub struct DnsRecord {
    /// `MX`, `TXT`, `CNAME`, `SRV` or `DS` (for `dnssec`); in a check's
    /// `server` list `A`, `AAAA`, `PTR`, `DS` or `TLSA`.
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// Fully qualified, with the trailing dot.
    pub name: String,
    /// In zone-file syntax: for MX the preference and host, for SRV the
    /// priority, weight, port and target.
    pub value: String,
    /// `mx`, `spf`, `dmarc`, `dkim`, `autoconfig`, `srv`, `wkd` or
    /// `dnssec`; in a check's `server` list `host`, `ptr`, `dnssec` or
    /// `dane`.
    pub purpose: &'static str,
    /// Mail does not work as it should without it.
    pub required: bool,
}

/// A `DnsRecord` with how it stands in DNS right now.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(example = json!({
    "type": "TXT", "name": "example.org.", "value": "v=spf1 mx -all",
    "purpose": "spf", "required": true,
    "status": "warning", "found": ["v=spf1 mx ~all"], "detail": "spf.soft_fail"
}))]
pub struct DnsRecordCheck {
    #[serde(flatten)]
    pub record: DnsRecord,
    /// `ok`, `warning` (works, but could be better), `missing` (no such
    /// record), `mismatch` (a record is there and it is wrong) or `error`
    /// (the lookup failed).
    #[schema(examples("ok", "warning", "missing", "mismatch", "error"))]
    pub status: &'static str,
    /// What DNS answered, in zone-file syntax like `value`; empty when
    /// nothing. For `spf` only the `v=spf1` records of the name.
    pub found: Vec<String>,
    /// Why, as a stable code, or `null`: `mx.other_host`, `mx.not_first`,
    /// `spf.multiple`, `spf.not_authorized`, `spf.soft_fail`, `spf.neutral`,
    /// `spf.pass_all`, `spf.unverified_include`, `dmarc.policy_none`,
    /// `dmarc.no_reports`, `dmarc.multiple`, `dmarc.invalid`,
    /// `wkd.no_certificate`, `wkd.other_host`,
    /// `dkim.other_key`, `dkim.revoked`, `ptr.other_name`,
    /// `dnssec.insecure`, `dnssec.bogus`, `dnssec.unavailable`,
    /// `dane.insecure`, `dane.other_key`, `dane.unusable`,
    /// `dane.next_key`, `dns.timeout` or `dns.failed`.
    #[schema(required = true)]
    pub detail: Option<&'static str>,
}

/// The live state of a domain's DNS records.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DnsCheck {
    pub checked_at: String,
    /// In the order of `GET /api/admin/domains/{name}/dns`.
    pub records: Vec<DnsRecordCheck>,
    /// About the server's own name, the same for every domain: `host`
    /// (it has an address), `ptr` (each address resolves back to it),
    /// `dnssec` (its addresses validate) and `dane` (its TLSA records
    /// cover the certificate it serves; a second one for a new key in the
    /// certificate file).
    pub server: Vec<DnsRecordCheck>,
}

/// A DKIM signing key, without its private part.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(example = json!({
    "selector": "rsa-20261127", "algorithm": "rsa", "state": "active",
    "createdAt": "2026-11-27T10:00:00Z", "activatedAt": "2026-11-27T10:00:00Z",
    "record": {"type": "TXT", "name": "rsa-20261127._domainkey.example.org.",
               "value": "v=DKIM1; k=rsa; p=...", "purpose": "dkim", "required": true}
}))]
pub struct DkimKey {
    pub selector: String,
    #[schema(examples("rsa", "ed25519"))]
    pub algorithm: &'static str,
    /// `pending` (waiting for its DNS record), `active` (signs mail) or
    /// `retired` (replaced, kept so mail already sent keeps verifying).
    #[schema(examples("pending", "active", "retired"))]
    pub state: &'static str,
    pub created_at: String,
    /// `null` while pending.
    #[schema(required = true)]
    pub activated_at: Option<String>,
    /// The record to publish for it.
    pub record: DnsRecord,
}

impl DkimKey {
    pub fn new(domain: &str, key: &DkimKeyInfo) -> Self {
        Self {
            selector: key.selector.clone(),
            algorithm: key.algorithm,
            state: key.state.as_str(),
            created_at: timestamp(key.created_at),
            activated_at: key.activated_at.map(timestamp),
            record: crate::dns::dkim_record(domain, key),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(example = json!({
    "id": "0193b9f2-7c1e-7d4a-9a51-3f0c2a1b4c5d", "address": "ana@example.org",
    "displayName": "Ana", "disabled": false, "quotaBytes": null,
    "usedBytes": 1048576, "aliases": ["sales@example.org"],
    "grants": [{"role": "domain_admin", "scope": "example.org"}],
    "createdAt": "2026-11-27T10:00:00Z", "lastLoginAt": null,
    "directory": {"hidden": false, "givenName": "Ana", "surname": "García",
                  "title": "Account manager", "department": "Sales",
                  "workPhone": "+34 910 000 000", "mobilePhone": null}
}))]
pub struct User {
    pub id: String,
    pub address: String,
    pub display_name: String,
    pub disabled: bool,
    /// `null` is unlimited. Stored and shown; delivery does not enforce it
    /// yet.
    #[schema(required = true)]
    pub quota_bytes: Option<u64>,
    pub used_bytes: u64,
    pub aliases: Vec<String>,
    pub grants: Vec<GrantDto>,
    pub created_at: String,
    /// `null` until the first successful login (web, IMAP or submission).
    #[schema(required = true)]
    pub last_login_at: Option<String>,
    /// Encryption key counts, read-only. Absent when the server has
    /// encryption off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keys: Option<crate::crypto::UserKeys>,
    /// What the global address list shows about the user besides the name
    /// and addresses (docs/contacts.md section 6).
    pub directory: UserDirectory,
}

/// A user's entry in the global address list.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UserDirectory {
    /// Hidden users still sign in and receive mail; other users cannot find
    /// them in the directory.
    pub hidden: bool,
    #[schema(required = true)]
    pub given_name: Option<String>,
    #[schema(required = true)]
    pub surname: Option<String>,
    #[schema(required = true)]
    pub title: Option<String>,
    #[schema(required = true)]
    pub department: Option<String>,
    #[schema(required = true)]
    pub work_phone: Option<String>,
    #[schema(required = true)]
    pub mobile_phone: Option<String>,
}

impl From<DirectoryFields> for UserDirectory {
    fn from(fields: DirectoryFields) -> Self {
        Self {
            hidden: fields.hidden,
            given_name: fields.given_name,
            surname: fields.surname,
            title: fields.title,
            department: fields.department,
            work_phone: fields.work_phone,
            mobile_phone: fields.mobile_phone,
        }
    }
}

/// A change to a user's directory entry. Fields left out keep their value;
/// `null` or `""` clears a text field. Text fields are at most 100
/// characters (`value.invalid`), phones at most 40 of digits, spaces and
/// `+()-./` (`phone.invalid`).
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirectoryPatch {
    #[serde(default)]
    pub hidden: Option<bool>,
    #[serde(default, deserialize_with = "double_option")]
    #[schema(value_type = Option<String>)]
    pub given_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    #[schema(value_type = Option<String>)]
    pub surname: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    #[schema(value_type = Option<String>)]
    pub title: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    #[schema(value_type = Option<String>)]
    pub department: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    #[schema(value_type = Option<String>)]
    pub work_phone: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    #[schema(value_type = Option<String>)]
    pub mobile_phone: Option<Option<String>>,
}

impl From<DirectoryPatch> for DirectoryUpdate {
    fn from(patch: DirectoryPatch) -> Self {
        Self {
            hidden: patch.hidden,
            given_name: patch.given_name,
            surname: patch.surname,
            title: patch.title,
            department: patch.department,
            work_phone: patch.work_phone,
            mobile_phone: patch.mobile_phone,
        }
    }
}

impl From<AccountInfo> for User {
    fn from(info: AccountInfo) -> Self {
        Self {
            id: info.account.id.to_string(),
            address: info.account.login,
            display_name: info.account.display_name,
            disabled: info.disabled,
            quota_bytes: info.quota_bytes,
            used_bytes: info.used_bytes,
            aliases: info.aliases,
            grants: info.grants.iter().map(GrantDto::from).collect(),
            created_at: timestamp(info.created_at),
            last_login_at: info.last_login_at.map(timestamp),
            keys: None,
            directory: info.directory.into(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Alias {
    pub address: String,
    pub user_id: String,
    /// The owner's primary address.
    pub user_address: String,
}

impl From<AliasInfo> for Alias {
    fn from(info: AliasInfo) -> Self {
        Self {
            address: info.address,
            user_id: info.account_id.to_string(),
            user_address: info.account_login,
        }
    }
}

macro_rules! list {
    ($name:ident, $item:ty) => {
        #[derive(Debug, Serialize, ToSchema)]
        #[serde(rename_all = "camelCase")]
        pub struct $name {
            pub items: Vec<$item>,
            /// Pass as `cursor` for the next page; `null` on the last.
            #[schema(required = true)]
            pub next_cursor: Option<String>,
            /// Matches for `q` and `domain`, over all pages.
            pub total: u64,
        }
    };
}

list!(DomainList, Domain);
list!(UserList, User);
list!(AliasList, Alias);

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateDomain {
    #[schema(example = "example.org")]
    pub name: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateUser {
    #[schema(example = "ana@example.org")]
    pub address: String,
    pub display_name: String,
    /// At least 10 characters.
    #[schema(min_length = 10)]
    pub password: String,
    /// Absent or `null` is unlimited.
    #[serde(default)]
    pub quota_bytes: Option<u64>,
    /// Only a server_admin may set grants.
    #[serde(default)]
    pub grants: Option<Vec<GrantDto>>,
    /// The user's directory entry; absent fields start empty, shown.
    #[serde(default)]
    pub directory: Option<DirectoryPatch>,
}

/// Fields left out keep their value.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateUser {
    #[serde(default)]
    pub display_name: Option<String>,
    /// At least 10 characters. Ends the user's other web sessions.
    #[serde(default)]
    #[schema(min_length = 10)]
    pub password: Option<String>,
    /// Disabling ends the user's web sessions and refuses their logins.
    #[serde(default)]
    pub disabled: Option<bool>,
    /// `null` makes the quota unlimited.
    #[serde(default, deserialize_with = "double_option")]
    #[schema(value_type = Option<u64>)]
    pub quota_bytes: Option<Option<u64>>,
    /// Replaces every grant. Only a server_admin may change grants.
    #[serde(default)]
    pub grants: Option<Vec<GrantDto>>,
    /// Changes the user's directory entry; takes effect at once for every
    /// user of the organization.
    #[serde(default)]
    pub directory: Option<DirectoryPatch>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateAlias {
    #[schema(example = "sales@example.org")]
    pub address: String,
    pub user_id: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateDkimKey {
    /// `rsa` or `ed25519`.
    #[schema(examples("rsa", "ed25519"))]
    pub algorithm: String,
}

/// The body is optional; without one, `force` is false.
#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct ActivateDkimKey {
    /// Activate even though DNS does not show the key's record (yet).
    #[serde(default)]
    pub force: Option<bool>,
}
