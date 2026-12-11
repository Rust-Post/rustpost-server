//! The Model Context Protocol server (docs/mcp.md): JSON-RPC messages in,
//! JSON-RPC messages out, and the tools an assistant may call. It knows
//! nothing about HTTP, OAuth or tokens: `rp-http` authenticates the request
//! and hands it over with the [`Caller`] it found.

mod folders;
mod mail;
mod protocol;
pub mod schema;
pub mod tool;

pub use protocol::{
    HANDSHAKE_VERSIONS, HEADER_MISMATCH, INSTRUCTIONS, INSUFFICIENT_SCOPE, INTERNAL_ERROR,
    INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND, MODERN_VERSION, PARSE_ERROR,
    UNSUPPORTED_PROTOCOL_VERSION, supported_versions,
};

use rp_mail::{Account, Mail};
use serde_json::Value;

#[cfg(test)]
mod tests;

/// One OAuth scope of the MCP resource.
pub struct ScopeInfo {
    pub name: &'static str,
    /// What granting it allows, in words for the consent page.
    pub description: &'static str,
}

/// The scope catalogue (docs/mcp.md 5.3). The authorization server reads it
/// for its metadata, for validation and for the default. Scopes do not
/// imply each other.
pub const SCOPES: &[ScopeInfo] = &[
    ScopeInfo {
        name: "mail:read",
        description: "List mailboxes; search and read messages",
    },
    ScopeInfo {
        name: "mail:write",
        description: "Mark, flag and move messages; save drafts",
    },
    ScopeInfo {
        name: "mail:send",
        description: "Send mail as the user",
    },
    ScopeInfo {
        name: "folders:write",
        description: "Write notes (briefs, summaries, notes, task lists) in the IA folder",
    },
];

/// What an authorization request without `scope` asks for.
pub const DEFAULT_SCOPE: &str = "mail:read";

/// Who is calling: the account, and the OAuth client and grant its token
/// belongs to.
pub struct Caller<'a> {
    pub account: &'a Account,
    pub client_id: &'a str,
    pub client_name: &'a str,
    pub grant_id: &'a str,
    /// The access token's scopes.
    pub scopes: &'a [String],
}

/// The values of the MCP request headers, when present.
#[derive(Default)]
pub struct Headers<'a> {
    /// `MCP-Protocol-Version`.
    pub protocol_version: Option<&'a str>,
    /// `Mcp-Method`.
    pub method: Option<&'a str>,
    /// `Mcp-Name`.
    pub name: Option<&'a str>,
}

/// What the transport sends back.
pub struct Reply {
    /// The HTTP status.
    pub status: u16,
    /// `None`: no body (an accepted notification).
    pub body: Option<Value>,
    /// Set with status 403: the scopes the refused call needs.
    pub insufficient_scope: Option<Vec<&'static str>>,
}

/// Answers one MCP request body: one JSON-RPC request or notification of
/// either protocol era (docs/mcp.md 5.2). It never fails: whatever is wrong
/// with the request becomes the JSON-RPC error and HTTP status of the
/// [`Reply`].
pub async fn handle(
    mail: &Mail,
    domains: rp_jmap::Domains<'_>,
    caller: &Caller<'_>,
    headers: &Headers<'_>,
    body: &[u8],
) -> Reply {
    protocol::handle(mail, domains, caller, headers, body).await
}
