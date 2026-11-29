//! IMAP wire format. `imap-codec` is an exact-pinned alpha, so it is confined
//! to [`decode`]: everything else sees our own [`Command`]. Responses are
//! encoded here by hand in [`encode`].

pub mod decode;
pub mod encode;
pub mod mutf7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bound {
    Value(u32),
    Star,
}

/// A sequence or UID set, such as `1:3,7,10:*`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NumSet(pub Vec<(Bound, Bound)>);

impl NumSet {
    /// `largest` is what `*` means for this mailbox.
    pub fn contains(&self, value: u32, largest: u32) -> bool {
        let resolve = |bound| match bound {
            Bound::Value(v) => v,
            Bound::Star => largest,
        };
        self.0.iter().any(|&(a, b)| {
            let (a, b) = (resolve(a), resolve(b));
            (a.min(b)..=a.max(b)).contains(&value)
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SectionKind {
    Full,
    Header,
    HeaderFields(Vec<String>),
    HeaderFieldsNot(Vec<String>),
    Text,
    Mime,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    pub path: Vec<u32>,
    pub kind: SectionKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchItem {
    Flags,
    Uid,
    InternalDate,
    Size,
    Envelope,
    /// `BODY`, or `BODYSTRUCTURE` when true.
    Structure(bool),
    Body {
        section: Section,
        partial: Option<(u32, u32)>,
        peek: bool,
    },
    Rfc822,
    Rfc822Header,
    Rfc822Text,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusItem {
    Messages,
    Recent,
    UidNext,
    UidValidity,
    Unseen,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Flags {
    pub sys: i64,
    pub deleted: bool,
    /// Lowercase: keywords are case-insensitive.
    pub keywords: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreKind {
    Add,
    Remove,
    Replace,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SearchKey {
    All,
    Answered,
    Deleted,
    Draft,
    Flagged,
    Seen,
    Unanswered,
    Undeleted,
    Undraft,
    Unflagged,
    Unseen,
    /// Lowercase, like stored keywords.
    Keyword(String),
    Unkeyword(String),
    Larger(u32),
    Smaller(u32),
    /// Internal date before, on or since a day, as days since 1970-01-01
    /// (UTC, the zone internal dates are served in).
    Before(i64),
    On(i64),
    Since(i64),
    /// This server keeps no \Recent flag, so NEW and RECENT match nothing
    /// and OLD matches everything (RFC 3501 6.4.4).
    New,
    Old,
    Recent,
    Seq(NumSet),
    Uid(NumSet),
    And(Vec<SearchKey>),
    Or(Box<SearchKey>, Box<SearchKey>),
    Not(Box<SearchKey>),
    /// A valid key this server cannot evaluate yet.
    Unsupported,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Capability,
    Noop,
    Logout,
    StartTls,
    Login {
        user: String,
        password: String,
    },
    Authenticate {
        mechanism: String,
        initial: Option<Vec<u8>>,
    },
    Select {
        mailbox: String,
        read_only: bool,
    },
    Unselect,
    Close,
    Check,
    Expunge {
        uids: Option<NumSet>,
    },
    List {
        reference: String,
        pattern: String,
        lsub: bool,
    },
    Status {
        mailbox: String,
        items: Vec<StatusItem>,
    },
    Append {
        mailbox: String,
        flags: Flags,
        date: Option<i64>,
        message: Vec<u8>,
    },
    Fetch {
        set: NumSet,
        items: Vec<FetchItem>,
        uid: bool,
    },
    Store {
        set: NumSet,
        kind: StoreKind,
        flags: Flags,
        silent: bool,
        uid: bool,
    },
    Search {
        keys: Vec<SearchKey>,
        uid: bool,
    },
    Id,
    Namespace,
    Subscribe {
        mailbox: String,
        subscribe: bool,
    },
    Copy {
        set: NumSet,
        mailbox: String,
        uid: bool,
    },
    Move {
        set: NumSet,
        mailbox: String,
        uid: bool,
    },
    Create {
        mailbox: String,
    },
    Delete {
        mailbox: String,
    },
    Rename {
        from: String,
        to: String,
    },
    Idle,
    Unsupported,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Tagged {
    pub tag: String,
    pub command: Command,
}
