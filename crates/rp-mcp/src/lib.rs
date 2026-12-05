//! The Model Context Protocol server (docs/mcp.md): JSON-RPC messages in,
//! JSON-RPC messages out, and the tools an assistant may call. It knows
//! nothing about HTTP, OAuth or tokens: `rp-http` authenticates the request
//! and hands it over with the [`Caller`] it found.

pub mod schema;

use rp_mail::{Account, Mail};
use serde_json::{Value, json};

/// One OAuth scope of the MCP resource.
pub struct ScopeInfo {
    pub name: &'static str,
}

/// The scope catalogue (docs/mcp.md 5.3). The authorization server reads it
/// for its metadata, for validation and for the default.
pub const SCOPES: &[ScopeInfo] = &[
    ScopeInfo { name: "mail:read" },
    ScopeInfo { name: "mail:write" },
    ScopeInfo { name: "mail:send" },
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

/// Answers one MCP request body.
pub async fn handle(
    _mail: &Mail,
    _domains: rp_jmap::Domains<'_>,
    _caller: &Caller<'_>,
    _headers: &Headers<'_>,
    _body: &[u8],
) -> Reply {
    Reply {
        status: 501,
        body: Some(json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": { "code": -32601, "message": "Not implemented" },
        })),
        insufficient_scope: None,
    }
}
