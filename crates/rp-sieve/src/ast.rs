//! The checked script: commands and tests with typed arguments.

use crate::compare::{Comparator, MatchType};
use crate::diag::Pos;
use crate::strings::Part;

/// A string argument.
#[derive(Clone, Debug)]
pub(crate) struct Str {
    /// After escapes and encoded characters, before variable expansion.
    pub raw: String,
    /// The variable references, or None for a constant string.
    pub parts: Option<Vec<Part>>,
    pub pos: Pos,
}

impl Str {
    pub fn constant(&self) -> Option<&str> {
        self.parts.is_none().then_some(self.raw.as_str())
    }
}

pub(crate) type StrList = Vec<Str>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AddressPart {
    All,
    LocalPart,
    Domain,
    User,
    Detail,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Matcher {
    pub kind: MatchType,
    pub comparator: Comparator,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Index {
    /// 1-based.
    pub n: u64,
    pub last: bool,
}

#[derive(Clone, Debug)]
pub(crate) enum Zone {
    /// The context's zone.
    Local,
    Original,
    Fixed(Str),
}

#[derive(Clone, Debug)]
pub(crate) enum Transform {
    Raw,
    Content(StrList),
    Text,
}

#[derive(Clone, Debug)]
pub(crate) struct Test {
    pub pos: Pos,
    pub kind: TestKind,
}

#[derive(Clone, Debug)]
pub(crate) enum TestKind {
    True,
    False,
    Not(Box<Test>),
    AllOf(Vec<Test>),
    AnyOf(Vec<Test>),
    Exists(StrList),
    Size {
        over: bool,
        limit: u64,
    },
    Header {
        matcher: Matcher,
        index: Option<Index>,
        names: StrList,
        keys: StrList,
    },
    Address {
        matcher: Matcher,
        part: AddressPart,
        index: Option<Index>,
        headers: StrList,
        keys: StrList,
    },
    Envelope {
        matcher: Matcher,
        part: AddressPart,
        parts: StrList,
        keys: StrList,
    },
    Body {
        matcher: Matcher,
        transform: Transform,
        keys: StrList,
    },
    HasFlag {
        matcher: Matcher,
        variables: Option<StrList>,
        keys: StrList,
    },
    String {
        matcher: Matcher,
        sources: StrList,
        keys: StrList,
    },
    Date {
        matcher: Matcher,
        index: Option<Index>,
        zone: Zone,
        header: Str,
        part: Str,
        keys: StrList,
    },
    CurrentDate {
        matcher: Matcher,
        zone: Zone,
        part: Str,
        keys: StrList,
    },
    MailboxExists(StrList),
    MailboxIdExists(StrList),
    SpecialUseExists {
        mailbox: Option<Str>,
        attributes: StrList,
    },
    SpamTest {
        matcher: Matcher,
        value: Str,
    },
    HasAttachment,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FlagOp {
    Set,
    Add,
    Remove,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Modifier {
    Lower,
    Upper,
    LowerFirst,
    UpperFirst,
    QuoteWildcard,
    Length,
}

impl Modifier {
    /// RFC 5229 §4.1: applied largest first; two of one precedence are an
    /// error.
    pub fn precedence(self) -> u8 {
        match self {
            Modifier::Lower | Modifier::Upper => 40,
            Modifier::LowerFirst | Modifier::UpperFirst => 30,
            Modifier::QuoteWildcard => 20,
            Modifier::Length => 10,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Vacation {
    pub days: Option<u64>,
    pub seconds: Option<u64>,
    pub subject: Option<Str>,
    pub from: Option<Str>,
    pub addresses: StrList,
    pub mime: bool,
    pub handle: Option<Str>,
    pub reason: Str,
}

#[derive(Clone, Debug)]
pub(crate) struct Command {
    pub pos: Pos,
    pub kind: CommandKind,
}

#[derive(Clone, Debug)]
pub(crate) enum CommandKind {
    /// if/elsif chain with an optional else.
    If {
        branches: Vec<(Test, Vec<Command>)>,
        otherwise: Option<Vec<Command>>,
    },
    Stop,
    Keep {
        flags: Option<StrList>,
    },
    Discard,
    Redirect {
        address: Str,
        copy: bool,
    },
    FileInto {
        mailbox: Str,
        copy: bool,
        flags: Option<StrList>,
        create: bool,
        mailbox_id: Option<Str>,
        special_use: Option<Str>,
    },
    Reject {
        reason: Str,
        extended: bool,
    },
    Vacation(Box<Vacation>),
    Flag {
        op: FlagOp,
        variable: Option<Str>,
        flags: StrList,
    },
    Set {
        name: String,
        modifiers: Vec<Modifier>,
        value: Str,
    },
}
