//! IMAP wire format. `imap-codec` is an exact-pinned alpha, so it is confined
//! to [`decode`]: everything else sees our own [`Command`]. Responses are
//! encoded here by hand in [`encode`].

mod cursor;
pub mod decode;
pub mod encode;
mod list;
pub mod mutf7;
mod search;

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

/// The set a FETCH, STORE, COPY, MOVE or UID EXPUNGE acts on: numbers, or
/// `$`, the result a `SEARCH RETURN (SAVE)` kept (SEARCHRES, RFC 5182, part
/// of RFC 9051 6.4.4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeqSet {
    Set(NumSet),
    Saved,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SectionKind {
    Full,
    Header,
    HeaderFields(Vec<String>),
    HeaderFieldsNot(Vec<String>),
    Text,
    Mime,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Section {
    pub path: Vec<u32>,
    pub kind: SectionKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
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
    /// CONDSTORE's `MODSEQ` (RFC 7162 3.1.4.1).
    ModSeq,
    /// `BINARY[part]` or, with `peek`, `BINARY.PEEK[part]` (RFC 9051
    /// 6.4.5, from RFC 3516): a part with its Content-Transfer-Encoding
    /// removed. `partial` counts decoded octets. An empty `section` names
    /// the whole message.
    Binary {
        section: Vec<u32>,
        partial: Option<(u32, u32)>,
        peek: bool,
    },
    /// `BINARY.SIZE[part]`: the length of what `Binary` would send.
    BinarySize(Vec<u32>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusItem {
    Messages,
    Recent,
    UidNext,
    UidValidity,
    Unseen,
    HighestModSeq,
    /// Messages with `\Deleted` (RFC 9051 6.3.11).
    Deleted,
    /// The mailbox's size in octets (RFC 8438, RFC 9051 6.3.11).
    Size,
    /// The octets an EXPUNGE would take away (RFC 9208 5.1), announced
    /// with `QUOTA=RES-STORAGE`.
    DeletedStorage,
}

/// The options of an extended LIST (RFC 5258), with the SPECIAL-USE
/// options of RFC 6154 and the STATUS return option of RFC 5819.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListOptions {
    /// Selection: only subscribed names (`SUBSCRIBED`).
    pub subscribed: bool,
    /// Selection: only mailboxes with a special use (`SPECIAL-USE`).
    pub special_use: bool,
    /// Selection: also parents with a descendant that meets the other
    /// selection options (`RECURSIVEMATCH`); always with `subscribed`.
    pub recursive_match: bool,
    /// Selection: remote mailboxes too (`REMOTE`); this server has none.
    pub remote: bool,
    /// Return: the `\Subscribed` attribute (`RETURN (SUBSCRIBED)`).
    pub return_subscribed: bool,
    /// Return: `\HasChildren` or `\HasNoChildren` (`RETURN (CHILDREN)`).
    pub return_children: bool,
    /// Return: the special-use attributes (`RETURN (SPECIAL-USE)`).
    pub return_special_use: bool,
    /// Return: a STATUS response for each listed mailbox
    /// (`RETURN (STATUS (...))`).
    pub return_status: Option<Vec<StatusItem>>,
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
    /// RFC 9051's `number64`: up to 2^63 - 1.
    Larger(u64),
    Smaller(u64),
    /// Internal date before, on or since a day, as days since 1970-01-01
    /// (UTC, the zone internal dates are served in).
    Before(i64),
    On(i64),
    Since(i64),
    /// The `Date:` header's day before, on or since a day, in the header's
    /// own zone (see `rp_mime::date_day`). A message without a valid Date
    /// header matches none of the three.
    SentBefore(i64),
    SentOn(i64),
    SentSince(i64),
    /// Case-insensitive substrings of the decoded envelope fields; for the
    /// address fields, of display names and addresses.
    From(String),
    To(String),
    Cc(String),
    Bcc(String),
    Subject(String),
    /// A top-level header field by name, and a substring of its decoded
    /// value; an empty string asks only that the field be present.
    Header(String, String),
    /// A substring of the decoded text parts.
    Body(String),
    /// A substring of the header fields or the decoded text parts.
    Text(String),
    /// `\Recent` belongs to the session (RFC 3501 2.3.2): RECENT is a
    /// message this session was the first to be shown, NEW one of those
    /// that is unseen, OLD any other.
    New,
    Old,
    Recent,
    Seq(NumSet),
    Uid(NumSet),
    /// `$` or `UID $`: the messages a `SEARCH RETURN (SAVE)` kept
    /// (RFC 5182). Both name the same messages.
    Saved,
    /// CONDSTORE's `MODSEQ`: a mod-sequence of at least this value. A
    /// per-flag entry, if given, is ignored: every flag of a message shares
    /// the message's mod-sequence, which RFC 7162 3.1.5 allows.
    ModSeq(u64),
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
    /// SELECT, or EXAMINE with `read_only`.
    Select {
        mailbox: String,
        read_only: bool,
        /// The `CONDSTORE` parameter (RFC 7162 3.1.8).
        condstore: bool,
        /// The `QRESYNC` parameter (RFC 7162 3.2.5).
        qresync: Option<QResync>,
    },
    Unselect,
    Close,
    Check,
    Expunge {
        uids: Option<SeqSet>,
    },
    /// LIST or LSUB. A basic LIST (RFC 3501) or an LSUB has one pattern and
    /// no `extended`; an extended LIST (RFC 5258) may have several patterns
    /// and has `extended`, even when it carries no option (`LIST () "" *`).
    List {
        reference: String,
        patterns: Vec<String>,
        lsub: bool,
        extended: Option<ListOptions>,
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
        set: SeqSet,
        items: Vec<FetchItem>,
        uid: bool,
        /// `CHANGEDSINCE` (RFC 7162 3.1.4.1).
        changed_since: Option<u64>,
        /// `VANISHED` (RFC 7162 3.2.6); only valid with UID FETCH.
        vanished: bool,
    },
    Store {
        set: SeqSet,
        kind: StoreKind,
        flags: Flags,
        silent: bool,
        uid: bool,
        /// `UNCHANGEDSINCE` (RFC 7162 3.1.3).
        unchanged_since: Option<u64>,
    },
    Search {
        /// The `CHARSET` argument, as given.
        charset: Option<String>,
        keys: Vec<SearchKey>,
        uid: bool,
        /// The result options (`RETURN (...)`, RFC 9051 6.4.4, from
        /// ESEARCH, RFC 4731), if any were given.
        ret: Option<SearchReturn>,
    },
    Id,
    Namespace,
    Subscribe {
        mailbox: String,
        subscribe: bool,
    },
    Copy {
        set: SeqSet,
        mailbox: String,
        uid: bool,
    },
    Move {
        set: SeqSet,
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
    /// ENABLE (RFC 5161), with the capability names uppercased.
    Enable {
        capabilities: Vec<String>,
    },
    /// GETQUOTA (RFC 9208 4.1.1): a quota root's name, not a mailbox name.
    GetQuota {
        root: String,
    },
    /// GETQUOTAROOT (RFC 9208 4.1.2). The mailbox need not exist.
    GetQuotaRoot {
        mailbox: String,
    },
    /// SETQUOTA (RFC 9208 4.1.3): resource names as imap-codec writes
    /// them (the ones RFC 9208 defines uppercase), with their limits. Only
    /// logged: SETQUOTA is refused whatever it asks.
    SetQuota {
        root: String,
        limits: Vec<(String, u64)>,
    },
    Unsupported,
}

/// The result options of a SEARCH (RFC 9051 6.4.4): what its ESEARCH
/// response carries, and whether its result is kept for `$`. `RETURN ()`
/// means `RETURN (ALL)`, and is read as that.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SearchReturn {
    pub min: bool,
    pub max: bool,
    pub all: bool,
    pub count: bool,
    /// `SAVE` (RFC 5182): keep the result for `$`.
    pub save: bool,
}

/// The QRESYNC SELECT parameter. The optional sequence match data only
/// narrows what the server must report, so it is not kept: VANISHED is
/// computed from tombstones, which are exact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QResync {
    pub uidvalidity: u32,
    pub modseq: u64,
    /// The UIDs the client knows about; all of them if absent.
    pub known_uids: Option<NumSet>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tagged {
    pub tag: String,
    pub command: Command,
}
