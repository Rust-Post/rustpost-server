//! What crosses the wire. Field names are camelCase, times RFC 3339 UTC.

use crate::extract::double_option;
use rp_mail::admin::{AccountInfo, AliasInfo, DomainInfo, Grant};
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
}

impl From<DomainInfo> for Domain {
    fn from(info: DomainInfo) -> Self {
        Self {
            name: info.name,
            users: info.users,
            aliases: info.aliases,
            created_at: timestamp(info.created_at),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(example = json!({
    "type": "MX", "name": "example.org.", "value": "10 mail.example.org.",
    "purpose": "mx", "required": true
}))]
pub struct DnsRecord {
    /// `MX`, `TXT`, `CNAME` or `SRV`.
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// Fully qualified, with the trailing dot.
    pub name: String,
    /// In zone-file syntax: for MX the preference and host, for SRV the
    /// priority, weight, port and target.
    pub value: String,
    /// `mx`, `spf`, `dmarc`, `dkim`, `autoconfig` or `srv`.
    pub purpose: &'static str,
    /// Mail does not work as it should without it.
    pub required: bool,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(example = json!({
    "id": "0193b9f2-7c1e-7d4a-9a51-3f0c2a1b4c5d", "address": "ana@example.org",
    "displayName": "Ana", "disabled": false, "quotaBytes": null,
    "usedBytes": 1048576, "aliases": ["sales@example.org"],
    "grants": [{"role": "domain_admin", "scope": "example.org"}],
    "createdAt": "2026-11-27T10:00:00Z", "lastLoginAt": null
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
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateAlias {
    #[schema(example = "sales@example.org")]
    pub address: String,
    pub user_id: String,
}
