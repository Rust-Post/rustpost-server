//! The tool table (docs/mcp.md 5.3 and 8).
//!
//! A tool is a row: its name, the scope it needs, its schemas, its
//! annotations and its handler. Rows are registered per module, so a new
//! family of tools (the `folders` of section 8) is a new module with its
//! own table and one more entry in [`MODULES`]; the protocol layer, the
//! transport and the authorization server do not change.
//!
//! The scope check lives here, in [`Tool::allowed`], and both `tools/list`
//! and `tools/call` go through it: a tool is never listed for a caller who
//! could not call it, and never called by one it was not listed for.

use crate::Caller;
use rp_jmap::Domains;
use rp_mail::Mail;
use serde_json::{Map, Value, json};
use std::future::Future;
use std::pin::Pin;

/// What a tool handler works with. The [`Caller`] says whose mailbox it is
/// and which client and grant is acting.
pub struct ToolCtx<'a> {
    pub mail: &'a Mail,
    pub domains: Domains<'a>,
    pub caller: &'a Caller<'a>,
}

/// The arguments of a call, already checked against the tool's
/// `inputSchema`.
pub type Args = Map<String, Value>;

/// Why a tool call produced no result.
#[derive(Debug)]
pub enum ToolError {
    /// Something the model can act on (an unknown id, a limit, a bad
    /// address): a result with `isError: true` and this message. The
    /// message is the server's own text and never quotes a message.
    Failed(String),
    /// The server failed. The cause is logged where it happened; the client
    /// hears only "Internal error".
    Internal,
}

impl ToolError {
    pub fn failed(message: impl Into<String>) -> Self {
        Self::Failed(message.into())
    }
}

/// The `structuredContent` of a successful call. It must conform to the
/// tool's `outputSchema`.
pub type ToolResult = Result<Value, ToolError>;

pub type ToolFuture<'a> = Pin<Box<dyn Future<Output = ToolResult> + Send + 'a>>;

/// The MCP tool annotations, all four spelled out so that no client falls
/// back on the protocol's defaults (which assume the worst).
#[derive(Clone, Copy)]
pub struct Annotations {
    pub read_only: bool,
    pub destructive: bool,
    pub idempotent: bool,
    pub open_world: bool,
}

pub struct Tool {
    /// 1 to 128 characters of `A-Za-z0-9_-.`.
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    /// The one scope a caller needs, a name from [`crate::SCOPES`].
    pub scope: &'static str,
    /// Root type `object`, `additionalProperties: false`.
    pub input_schema: fn() -> Value,
    pub output_schema: fn() -> Value,
    pub annotations: Annotations,
    pub handler: for<'a> fn(&'a ToolCtx<'a>, Args) -> ToolFuture<'a>,
}

impl Tool {
    /// Whether the caller's token carries this tool's scope. Scopes do not
    /// imply each other.
    pub fn allowed(&self, caller: &Caller<'_>) -> bool {
        caller.scopes.iter().any(|scope| scope == self.scope)
    }

    /// The `Tool` object of `tools/list`.
    pub fn definition(&self) -> Value {
        json!({
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputSchema": (self.input_schema)(),
            "outputSchema": (self.output_schema)(),
            "annotations": {
                "title": self.title,
                "readOnlyHint": self.annotations.read_only,
                "destructiveHint": self.annotations.destructive,
                "idempotentHint": self.annotations.idempotent,
                "openWorldHint": self.annotations.open_world,
            },
        })
    }
}

/// Every tool module's table.
pub static MODULES: &[&[Tool]] = &[crate::mail::TOOLS, crate::folders::TOOLS];

/// All tools, in the order `tools/list` shows them.
pub fn all() -> impl Iterator<Item = &'static Tool> {
    MODULES.iter().flat_map(|module| module.iter())
}

pub fn find(name: &str) -> Option<&'static Tool> {
    all().find(|tool| tool.name == name)
}
