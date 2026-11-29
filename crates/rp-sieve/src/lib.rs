//! The Sieve mail filtering language (RFC 5228 and the extensions of
//! docs/sieve.md 2.2): lexer, parser, checker and interpreter. No I/O:
//! the message and the account's mailboxes are behind traits, and
//! [`run`] has no side effects, so delivery can plan first and execute
//! later (docs/sieve.md 3.1).

mod address;
mod ast;
mod check;
mod compare;
mod date;
mod diag;
mod extensions;
mod flags;
mod interp;
mod lexer;
pub mod marker;
mod parser;
mod strings;

pub use address::{Address, parse_addresses};
pub use diag::{Code, Diagnostic, RuntimeCode, RuntimeError};
pub use extensions::Extensions;

use diag::Pos;

/// Limits applied by [`compile`] (docs/sieve.md 2.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompileLimits {
    pub max_bytes: usize,
    pub max_depth: u32,
    pub max_nodes: u32,
    pub max_string: usize,
    pub max_variables: u32,
    /// Only for warnings: redirects beyond this are reported.
    pub max_redirects: u32,
}

impl CompileLimits {
    /// Section 2.5: 64 KiB scripts, 32 levels, 10,000 nodes, 64 KiB
    /// strings, 128 variables, 4 redirects.
    pub const DEFAULT: CompileLimits = CompileLimits {
        max_bytes: 65_536,
        max_depth: 32,
        max_nodes: 10_000,
        max_string: 65_536,
        max_variables: 128,
        max_redirects: 4,
    };
}

impl Default for CompileLimits {
    fn default() -> Self {
        CompileLimits::DEFAULT
    }
}

/// A checked script, ready to [`run`]. Send + Sync; cheap to share in an
/// `Arc`.
#[derive(Clone, Debug)]
pub struct Compiled {
    commands: Vec<ast::Command>,
    required: u32,
    targets: Vec<check::LiteralTarget>,
}

/// A script that compiled, with its warnings.
#[derive(Clone, Debug)]
pub struct Checked {
    pub script: Compiled,
    pub warnings: Vec<Diagnostic>,
}

/// At most this many errors are returned.
const MAX_ERRORS: usize = 10;

/// Parses and checks a script. Errors come sorted by position; at most
/// 10 are returned. Warnings (redirect limit, clamped vacation interval)
/// come with the compiled script; for unknown mailboxes see
/// [`Compiled::mailbox_warnings`].
pub fn compile(
    text: &str,
    extensions: Extensions,
    limits: &CompileLimits,
) -> Result<Checked, Vec<Diagnostic>> {
    compile_with(text, extensions, limits, false)
}

/// [`compile`] for running a rule on stored mail (docs/sieve.md 3.10):
/// `redirect`, `vacation`, `reject`, `ereject` and `fileinto :create` are
/// errors with [`Code::NotAllowedInRun`].
pub fn compile_run(
    text: &str,
    extensions: Extensions,
    limits: &CompileLimits,
) -> Result<Checked, Vec<Diagnostic>> {
    compile_with(text, extensions, limits, true)
}

fn compile_with(
    text: &str,
    extensions: Extensions,
    limits: &CompileLimits,
    run_mode: bool,
) -> Result<Checked, Vec<Diagnostic>> {
    if text.len() > limits.max_bytes {
        return Err(vec![Diagnostic::new(
            Pos::START,
            Code::TooLarge,
            format!("the script is larger than {} bytes", limits.max_bytes),
        )]);
    }
    let raw = parser::parse(text, limits.max_depth, limits.max_nodes).map_err(|e| vec![e])?;
    match check::check(raw, extensions, limits, run_mode) {
        Ok(checked) => {
            let mut warnings = checked.warnings;
            sort(&mut warnings);
            Ok(Checked {
                script: Compiled {
                    commands: checked.commands,
                    required: checked.required,
                    targets: checked.targets,
                },
                warnings,
            })
        }
        Err(mut errors) => {
            sort(&mut errors);
            errors.truncate(MAX_ERRORS);
            Err(errors)
        }
    }
}

fn sort(diags: &mut [Diagnostic]) {
    diags.sort_by_key(|d| (d.line, d.column));
}

impl Compiled {
    /// Whether the script requires `name` (e.g. "spamtest", section 3.4).
    /// "vacation-seconds" implies "vacation".
    pub fn requires(&self, name: &str) -> bool {
        let bit = extensions::bit_of(name);
        bit != 0 && self.required & bit == bit
    }

    /// The extensions the script requires.
    pub fn required(&self) -> Extensions {
        Extensions::from_bits(self.required)
    }

    /// Literal fileinto targets, for the UnknownMailbox warning. Targets
    /// with `:create` are left out.
    pub fn literal_mailboxes(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for t in self.targets.iter().filter(|t| !t.create) {
            if !out.contains(&t.mailbox) {
                out.push(t.mailbox.clone());
            }
        }
        out
    }

    /// `UnknownMailbox` warnings for literal `fileinto` targets that
    /// would not be found in `mailboxes` (by `:mailboxid`, then
    /// `:specialuse`, then name; `:create` targets are never reported),
    /// sorted by position.
    pub fn mailbox_warnings(&self, mailboxes: &dyn Mailboxes) -> Vec<Diagnostic> {
        let mut out = Vec::new();
        for t in &self.targets {
            let found = t.create
                || t.mailbox_id
                    .as_deref()
                    .is_some_and(|id| mailboxes.id_exists(id))
                || t.special_use
                    .as_ref()
                    .is_some_and(|a| mailboxes.special_use_exists(None, std::slice::from_ref(a)))
                || mailboxes.exists(&t.mailbox);
            if !found {
                out.push(Diagnostic::new(
                    t.pos,
                    Code::UnknownMailbox,
                    format!(
                        "mailbox \"{}\" does not exist; mail will go to the Inbox",
                        t.mailbox
                    ),
                ));
            }
        }
        sort(&mut out);
        out
    }
}

/// RFC 5173 body transforms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BodyTransform {
    /// The undecoded body as one string.
    Raw,
    /// The MIME parts of the given content types, decoded.
    Content,
    /// The text of the message, decoded.
    Text,
}

/// What the interpreter may ask about the message. rp-mail implements it
/// over rp-mime; tests implement it over a map.
pub trait Message {
    /// Header field values in order, unfolded, RFC 2047-decoded, top level.
    fn header(&self, name: &str) -> Vec<String>;
    /// Addresses in a header field (any field the script names).
    fn addresses(&self, name: &str) -> Vec<Address>;
    fn size(&self) -> u64;
    /// RFC 5173 transforms; `types` is the :content list. At most `cap`
    /// bytes of each string are needed.
    fn body(&self, transform: BodyTransform, types: &[String], cap: usize) -> Vec<String>;
    fn has_attachment(&self) -> bool;
    /// The addresses of each field named `name`, one list per field in
    /// order (for `address :index`, RFC 5260 §6). The default reads
    /// [`Message::header`] with [`parse_addresses`].
    fn addresses_by_field(&self, name: &str) -> Vec<Vec<Address>> {
        self.header(name)
            .iter()
            .map(|v| parse_addresses(v))
            .collect()
    }
}

/// What the interpreter may ask about the account's mailboxes.
pub trait Mailboxes {
    fn exists(&self, path: &str) -> bool;
    fn id_exists(&self, id: &str) -> bool;
    fn special_use_exists(&self, mailbox: Option<&str>, attributes: &[String]) -> bool;
}

/// The SMTP envelope of this delivery.
#[derive(Clone, Copy, Debug)]
pub struct Envelope<'a> {
    /// `MAIL FROM`; "" for the null reverse-path.
    pub from: &'a str,
    /// The `RCPT TO` this account was named by.
    pub to: &'a str,
}

/// The spam verdict as RFC 5235 sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spam {
    /// 0 to 10.
    pub value: u8,
    /// "7 score=8.1 required=5.0". Either the whole normalized result or
    /// only the text after the number; the interpreter puts the number
    /// in front when it is missing.
    pub text: String,
}

pub struct Context<'a> {
    pub message: &'a dyn Message,
    pub mailboxes: &'a dyn Mailboxes,
    /// None when running on stored mail.
    pub envelope: Option<Envelope<'a>>,
    /// None: spamtest answers "0".
    pub spam: Option<Spam>,
    pub now: jiff::Timestamp,
    /// For date/currentdate without :zone.
    pub zone: jiff::tz::TimeZone,
    pub max_steps: u64,
    pub max_actions: u32,
}

/// What a run decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// In script order, duplicates merged (RFC 5228 §2.10.3).
    pub actions: Vec<Action>,
    /// Some(flags) when the implicit keep was not cancelled.
    pub implicit_keep: Option<Vec<String>>,
    /// Then actions is empty and implicit_keep is Some.
    pub error: Option<RuntimeError>,
    pub steps: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Keep {
        flags: Vec<String>,
    },
    FileInto {
        mailbox: String,
        mailbox_id: Option<String>,
        special_use: Option<String>,
        create: bool,
        copy: bool,
        flags: Vec<String>,
    },
    /// `address` is the addr-spec (a display name is removed).
    Redirect {
        address: String,
        copy: bool,
    },
    Discard,
    /// extended: ereject
    Reject {
        reason: String,
        extended: bool,
    },
    Vacation(VacationAction),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VacationAction {
    /// Already clamped.
    pub interval_seconds: u64,
    pub subject: Option<String>,
    /// The addr-spec of `:from`, when given.
    pub from: Option<String>,
    pub addresses: Vec<String>,
    pub mime: bool,
    pub reason: String,
    /// RFC 5230 §4.2: from :handle, or from the unexpanded parameters,
    /// each length-prefixed, then SHA-256.
    pub identity: [u8; 32],
}

/// Runs a compiled script. Never panics and never exceeds
/// `ctx.max_steps`; the same inputs give the same outcome and steps.
pub fn run(script: &Compiled, ctx: &Context<'_>) -> Outcome {
    interp::run(script, ctx)
}

/// The default step budget of section 2.5.
pub const DEFAULT_MAX_STEPS: u64 = 100_000;
/// The default action limit of section 2.5.
pub const DEFAULT_MAX_ACTIONS: u32 = 64;
/// At most this many bytes of each body string are searched (section 2.5).
pub const BODY_CAP: usize = 1 << 20;
