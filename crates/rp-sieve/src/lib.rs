//! TEMPORARY STUB of package A's `rp-sieve` (docs/sieve.md section 3.1),
//! so package B builds before A1 lands. It has the API of section 3.1 and
//! no language: `compile` accepts any non-empty text and `run` keeps.
//! This commit is reverted when `sieve-a` is merged.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extensions(u32);

const NAMES: [&str; 21] = [
    "fileinto",
    "reject",
    "ereject",
    "envelope",
    "encoded-character",
    "imap4flags",
    "copy",
    "body",
    "variables",
    "vacation",
    "vacation-seconds",
    "relational",
    "comparator-i;ascii-numeric",
    "subaddress",
    "date",
    "index",
    "mailbox",
    "mailboxid",
    "special-use",
    "spamtest",
    "vnd.rustpost.attachment",
];

impl Extensions {
    pub const ALL: Extensions = Extensions((1 << 21) - 1);

    pub fn names(self) -> Vec<&'static str> {
        NAMES
            .iter()
            .enumerate()
            .filter(|(i, _)| self.0 & (1 << i) != 0)
            .map(|(_, n)| *n)
            .collect()
    }

    pub fn without(self, name: &str) -> Extensions {
        match NAMES.iter().position(|n| *n == name) {
            Some(i) => Extensions(self.0 & !(1 << i)),
            None => self,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CompileLimits {
    pub max_bytes: usize,
    pub max_depth: u32,
    pub max_nodes: u32,
    pub max_string: usize,
    pub max_variables: u32,
    pub max_redirects: u32,
}

impl CompileLimits {
    pub const DEFAULT: CompileLimits = CompileLimits {
        max_bytes: 65536,
        max_depth: 32,
        max_nodes: 10_000,
        max_string: 65536,
        max_variables: 128,
        max_redirects: 4,
    };
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub line: u32,
    pub column: u32,
    pub code: Code,
    pub message: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    Syntax,
    UnterminatedString,
    UnterminatedComment,
    BadEncodedCharacter,
    UnknownCommand,
    UnknownTest,
    UnknownTag,
    UnknownComparator,
    MissingRequire,
    UnsupportedExtension,
    BadArgument,
    MisplacedCommand,
    IncompatibleArguments,
    TooLarge,
    TooDeep,
    TooManyNodes,
    TooManyVariables,
    RedirectLimit,
    VacationClamped,
    UnknownMailbox,
}

#[derive(Clone, Debug)]
pub struct Compiled {
    text: String,
}

#[derive(Clone, Debug)]
pub struct Checked {
    pub script: Compiled,
    pub warnings: Vec<Diagnostic>,
}

pub fn compile(
    text: &str,
    _extensions: Extensions,
    _limits: &CompileLimits,
) -> Result<Checked, Vec<Diagnostic>> {
    if text.trim().is_empty() {
        return Err(vec![Diagnostic {
            line: 1,
            column: 1,
            code: Code::Syntax,
            message: "empty script".into(),
        }]);
    }
    Ok(Checked {
        script: Compiled { text: text.into() },
        warnings: Vec::new(),
    })
}

impl Compiled {
    pub fn requires(&self, name: &str) -> bool {
        self.text.contains(&format!("\"{name}\""))
    }

    pub fn literal_mailboxes(&self) -> Vec<String> {
        Vec::new()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub local: String,
    pub domain: String,
    pub display: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyTransform {
    Raw,
    Content,
    Text,
}

pub trait Message {
    fn header(&self, name: &str) -> Vec<String>;
    fn addresses(&self, name: &str) -> Vec<Address>;
    fn size(&self) -> u64;
    fn body(&self, transform: BodyTransform, types: &[String], cap: usize) -> Vec<String>;
    fn has_attachment(&self) -> bool;
}

pub trait Mailboxes {
    fn exists(&self, path: &str) -> bool;
    fn id_exists(&self, id: &str) -> bool;
    fn special_use_exists(&self, mailbox: Option<&str>, attributes: &[String]) -> bool;
}

pub struct Envelope<'a> {
    pub from: &'a str,
    pub to: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spam {
    pub value: u8,
    pub text: String,
}

pub struct Context<'a> {
    pub message: &'a dyn Message,
    pub mailboxes: &'a dyn Mailboxes,
    pub envelope: Option<Envelope<'a>>,
    pub spam: Option<Spam>,
    pub now: jiff::Timestamp,
    pub zone: jiff::tz::TimeZone,
    pub max_steps: u64,
    pub max_actions: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub actions: Vec<Action>,
    pub implicit_keep: Option<Vec<String>>,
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
    Redirect {
        address: String,
        copy: bool,
    },
    Discard,
    Reject {
        reason: String,
        extended: bool,
    },
    Vacation(VacationAction),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VacationAction {
    pub interval_seconds: u64,
    pub subject: Option<String>,
    pub from: Option<String>,
    pub addresses: Vec<String>,
    pub mime: bool,
    pub reason: String,
    pub identity: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeError {
    pub line: u32,
    pub column: u32,
    pub code: RuntimeCode,
    pub message: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeCode {
    Budget,
    TooManyActions,
    IncompatibleActions,
    BadAddress,
    BadMailboxName,
    DuplicateVacation,
    Loop,
}

pub fn run(_script: &Compiled, _ctx: &Context<'_>) -> Outcome {
    Outcome {
        actions: Vec::new(),
        implicit_keep: Some(Vec::new()),
        error: None,
        steps: 0,
    }
}

pub mod marker {
    pub fn is_generated(_text: &str) -> bool {
        false
    }
}
