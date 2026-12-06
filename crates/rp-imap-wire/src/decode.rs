//! Client-to-server decoding, on top of `imap-codec`'s fragmentizer.

use crate::{
    Bound, Command, FetchItem, Flags, NumSet, QResync, SearchKey, Section, SectionKind, SeqSet,
    StatusItem, StoreKind, Tagged,
};
use imap_codec::fragmentizer::{
    DecodeMessageError, FragmentInfo, Fragmentizer, LiteralAnnouncement,
};
use imap_codec::imap_types::auth::AuthenticateData;
use imap_codec::imap_types::command::{CommandBody, FetchModifier, SelectParameter, StoreModifier};
use imap_codec::imap_types::core::{AString, LiteralMode};
use imap_codec::imap_types::extensions::binary::LiteralOrLiteral8;
use imap_codec::imap_types::fetch::{
    MacroOrMessageDataItemNames, MessageDataItemName, Part, Section as WireSection,
};
use imap_codec::imap_types::flag::{Flag, StoreResponse, StoreType};
use imap_codec::imap_types::mailbox::{ListMailbox, Mailbox};
use imap_codec::imap_types::search::SearchKey as WireKey;
use imap_codec::imap_types::sequence::{SeqOrUid, Sequence, SequenceSet};
use imap_codec::imap_types::status::StatusDataItemName;
use imap_codec::{AuthenticateDataCodec, CommandCodec, IdleDoneCodec};
use rp_core::flags;
use std::num::NonZeroU32;

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Command(Tagged),
    /// The client announced a literal: reply with a continuation.
    SendContinuation,
    AuthData(Vec<u8>),
    AuthCancelled,
    /// The client ended IDLE with `DONE`.
    IdleDone,
    /// The client sent something other than `DONE` while idling.
    IdleInvalid,
    /// A tagged command could not be parsed.
    Bad {
        tag: String,
    },
    /// A line was unparsable and had no tag.
    Malformed,
    /// The input cannot be framed safely past this point: a command grew
    /// past the limit, or announced a non-synchronizing literal it has no
    /// room for, whose octets the client sends without waiting. Nothing is
    /// decoded after this; the connection must end.
    TooLarge,
}

pub struct Decoder {
    fragmentizer: Fragmentizer,
    /// The most octets a command may take, its literals included.
    limit: u32,
    authenticating: bool,
    idling: bool,
    /// Set with [`Event::TooLarge`]: the input is given up on for good.
    closed: bool,
}

impl Decoder {
    pub fn new(max_message: u32) -> Self {
        Self {
            fragmentizer: Fragmentizer::new(max_message),
            limit: max_message,
            authenticating: false,
            idling: false,
            closed: false,
        }
    }

    /// The next line ends IDLE rather than being a command.
    pub fn expect_idle_done(&mut self) {
        self.idling = true;
    }

    pub fn push(&mut self, bytes: &[u8]) {
        // Input given up on is neither decoded nor kept.
        if !self.closed {
            self.fragmentizer.enqueue_bytes(bytes);
        }
    }

    /// The next line is SASL data rather than a command.
    pub fn expect_auth_data(&mut self) {
        self.authenticating = true;
    }

    /// Returns the next event, or `None` if more bytes are needed or the
    /// input was given up on after [`Event::TooLarge`].
    pub fn next_event(&mut self) -> Option<Event> {
        if self.closed {
            return None;
        }
        loop {
            let fragment = self.fragmentizer.progress()?;
            if let FragmentInfo::Line {
                announcement: Some(LiteralAnnouncement { mode, length }),
                ..
            } = fragment
            {
                if !self.has_room_for(length) {
                    return Some(self.reject_literal(mode));
                }
                if mode == LiteralMode::Sync {
                    return Some(Event::SendContinuation);
                }
                continue;
            }
            if self.fragmentizer.is_max_message_size_exceeded() {
                return Some(self.close());
            }
            // The fragmentizer counts a literal's length in 32 bits and
            // takes a longer count for text, so the line looks like a whole
            // command. A non-synchronizing literal's octets follow all the
            // same.
            if matches!(fragment, FragmentInfo::Line { .. })
                && ends_with_nonsync_announcement(self.fragmentizer.fragment_bytes(fragment))
            {
                return Some(self.reject_literal(LiteralMode::NonSync));
            }
            if !self.fragmentizer.is_message_complete() {
                continue;
            }
            return Some(if self.authenticating {
                self.decode_auth_data()
            } else if self.idling {
                self.decode_idle_done()
            } else {
                self.decode_command()
            });
        }
    }

    /// Whether the command can still end within the limit with a literal
    /// of `length` octets: room for the octets and for the CRLF that must
    /// follow them (RFC 9051 7.6). Without it the command can only grow
    /// past the limit, so the literal is refused as it is announced rather
    /// than uploaded in vain.
    fn has_room_for(&self, length: u32) -> bool {
        let read = self.fragmentizer.message_bytes().len() as u64;
        !self.fragmentizer.is_max_message_size_exceeded()
            && read + u64::from(length) + 2 <= u64::from(self.limit)
    }

    /// Refuses a literal the command has no room for, before any of it is
    /// read.
    fn reject_literal(&mut self, mode: LiteralMode) -> Event {
        if mode == LiteralMode::NonSync {
            // The client sends these octets without waiting (RFC 7888 3).
            // Skipping the command would read them as commands, and a
            // message's content is often someone else's choice. RFC 7888 4
            // allows reading them only to throw them away, which can take
            // 4 GiB, or ending the connection: this ends it.
            return self.close();
        }
        // The client sends a synchronizing literal only after a
        // continuation. A BAD in its place stops the command there (RFC
        // 9051 2.2.1), so the next line is the client's next command, with
        // a tag or without. Neither a SASL response nor DONE has a literal,
        // so in those the exchange ends, as it does on any other wrong line.
        let event = if self.authenticating {
            Event::AuthCancelled
        } else if self.idling {
            Event::IdleInvalid
        } else {
            match self.fragmentizer.decode_tag() {
                Some(tag) => Event::Bad {
                    tag: tag.as_ref().to_owned(),
                },
                None => Event::Malformed,
            }
        };
        self.authenticating = false;
        self.idling = false;
        self.fragmentizer.skip_message();
        event
    }

    /// Gives up on the input: nothing after this point is decoded, so no
    /// octet the client sent as data can be read as a command.
    fn close(&mut self) -> Event {
        self.closed = true;
        Event::TooLarge
    }

    fn decode_auth_data(&mut self) -> Event {
        self.authenticating = false;
        match self
            .fragmentizer
            .decode_message(&AuthenticateDataCodec::default())
        {
            Ok(AuthenticateData::Continue(data)) => Event::AuthData(data.declassify().to_vec()),
            Ok(AuthenticateData::Cancel) => Event::AuthCancelled,
            Err(_) => Event::AuthCancelled,
        }
    }

    fn decode_idle_done(&mut self) -> Event {
        self.idling = false;
        match self.fragmentizer.decode_message(&IdleDoneCodec::default()) {
            Ok(_) => Event::IdleDone,
            Err(_) => Event::IdleInvalid,
        }
    }

    fn decode_command(&mut self) -> Event {
        let decoded = self.fragmentizer.decode_message(&CommandCodec::default());
        match decoded {
            Ok(command) => {
                let tag = command.tag.as_ref().to_owned();
                match convert(command.body) {
                    Some(command) => Event::Command(Tagged { tag, command }),
                    None => Event::Bad { tag },
                }
            }
            Err(DecodeMessageError::DecodingFailure(_))
            | Err(DecodeMessageError::DecodingRemainder { .. }) => {
                let tag = self.fragmentizer.decode_tag();
                let message = self.fragmentizer.message_bytes();
                // What imap-codec cannot read: the extended LIST (RFC
                // 5258), SEARCH with result options, `$` or `number64`
                // (RFC 9051), and `$` as the set of other commands (RFC
                // 5182). Each gives a command only when it uses one of
                // those, so imap-codec decides everything else.
                let command = crate::list::parse(message)
                    .or_else(|| crate::search::parse(message))
                    .or_else(|| saved_set(message));
                match (tag, command) {
                    (Some(tag), Some(command)) => Event::Command(Tagged {
                        tag: tag.as_ref().to_owned(),
                        command,
                    }),
                    (Some(tag), None) => Event::Bad {
                        tag: tag.as_ref().to_owned(),
                    },
                    (None, _) => Event::Malformed,
                }
            }
            Err(DecodeMessageError::MessageTooLong { .. })
            | Err(DecodeMessageError::MessagePoisoned { .. }) => {
                match self.fragmentizer.decode_tag() {
                    Some(tag) => Event::Bad {
                        tag: tag.as_ref().to_owned(),
                    },
                    None => Event::Malformed,
                }
            }
        }
    }
}

/// The commands whose set may be `$` (RFC 5182): FETCH, STORE, COPY and
/// MOVE, with UID or without, and UID EXPUNGE. The `$` stands where the set
/// does, right after the name, so it is swapped for `1`, which takes as
/// many octets and leaves any literal where it was announced; imap-codec
/// reads the rest, and the set it reads, `1`, becomes [`SeqSet::Saved`].
/// `None` if the message is none of those with `$` as its set, or if
/// imap-codec refuses the rest.
fn saved_set(message: &[u8]) -> Option<Command> {
    let mut input = crate::cursor::Cursor::new(message);
    input.tag()?;
    input.sp()?;
    let mut name = input.atom()?;
    let uid = name.eq_ignore_ascii_case("UID");
    if uid {
        input.sp()?;
        name = input.atom()?;
    }
    let expunge = uid && name.eq_ignore_ascii_case("EXPUNGE");
    if !expunge
        && !["FETCH", "STORE", "COPY", "MOVE"]
            .iter()
            .any(|n| name.eq_ignore_ascii_case(n))
    {
        return None;
    }
    input.sp()?;
    let at = input.at;
    input.expect(b'$')?;
    // `$` is the whole set: `$,1` is no set.
    match input.peek()? {
        b' ' => {}
        b'\r' if expunge => {}
        _ => return None,
    }
    let mut swapped = message.to_vec();
    swapped[at] = b'1';
    let (rest, command) =
        imap_codec::decode::Decoder::decode(&CommandCodec::default(), &swapped).ok()?;
    if !rest.is_empty() {
        return None;
    }
    let one = SeqSet::Set(NumSet(vec![(Bound::Value(1), Bound::Value(1))]));
    let saved = |set: SeqSet| (set == one).then_some(SeqSet::Saved);
    Some(match convert(command.body)? {
        Command::Fetch {
            set,
            items,
            uid,
            changed_since,
            vanished,
        } => Command::Fetch {
            set: saved(set)?,
            items,
            uid,
            changed_since,
            vanished,
        },
        Command::Store {
            set,
            kind,
            flags,
            silent,
            uid,
            unchanged_since,
        } => Command::Store {
            set: saved(set)?,
            kind,
            flags,
            silent,
            uid,
            unchanged_since,
        },
        Command::Copy { set, mailbox, uid } => Command::Copy {
            set: saved(set)?,
            mailbox,
            uid,
        },
        Command::Move { set, mailbox, uid } => Command::Move {
            set: saved(set)?,
            mailbox,
            uid,
        },
        Command::Expunge { uids: Some(set) } => Command::Expunge {
            uids: Some(saved(set)?),
        },
        _ => return None,
    })
}

/// Whether `line` ends with `{n+}` before its line ending: RFC 7888 3 makes
/// that a non-synchronizing literal's announcement, whatever `n` is. The
/// ending is CRLF or LF alone, as the fragmentizer takes either.
fn ends_with_nonsync_announcement(line: &[u8]) -> bool {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let Some(count) = line.strip_suffix(b"+}") else {
        return false;
    };
    let digits = count
        .iter()
        .rev()
        .take_while(|b| b.is_ascii_digit())
        .count();
    digits > 0 && count[..count.len() - digits].ends_with(b"{")
}

fn text(value: &AString<'_>) -> Option<String> {
    String::from_utf8(value.as_ref().to_vec()).ok()
}

/// Mailbox names arrive in modified UTF-7 and leave this crate as Unicode.
fn mailbox(value: &Mailbox<'_>) -> Option<String> {
    match value {
        Mailbox::Inbox => Some("INBOX".to_owned()),
        Mailbox::Other(other) => String::from_utf8(other.as_ref().to_vec())
            .ok()
            .map(|name| crate::mutf7::decode(&name)),
    }
}

fn pattern(value: &ListMailbox<'_>) -> Option<String> {
    let bytes = match value {
        ListMailbox::Token(token) => token.as_ref().to_vec(),
        ListMailbox::String(string) => string.as_ref().to_vec(),
    };
    String::from_utf8(bytes)
        .ok()
        .map(|name| crate::mutf7::decode(&name))
}

fn bound(value: &SeqOrUid) -> Bound {
    match value {
        SeqOrUid::Value(v) => Bound::Value(v.get()),
        SeqOrUid::Asterisk => Bound::Star,
    }
}

fn num_set(set: &SequenceSet) -> NumSet {
    NumSet(
        set.0
            .as_ref()
            .iter()
            .map(|sequence| match sequence {
                Sequence::Single(single) => (bound(single), bound(single)),
                Sequence::Range(a, b) => (bound(a), bound(b)),
            })
            .collect(),
    )
}

/// Keywords are kept once each, in the order first given. A STORE is read
/// before login and may hold as many keywords as the size limit allows, so
/// repeats are found in a set, not by searching the list each time.
fn store_flags(values: &[Flag<'_>]) -> Flags {
    let mut result = Flags::default();
    let mut seen = std::collections::HashSet::new();
    for value in values {
        match value {
            Flag::Answered => result.sys |= flags::ANSWERED,
            Flag::Draft => result.sys |= flags::DRAFT,
            Flag::Flagged => result.sys |= flags::FLAGGED,
            Flag::Seen => result.sys |= flags::SEEN,
            Flag::Deleted => result.deleted = true,
            Flag::Keyword(atom) => {
                let keyword = atom.as_ref().to_ascii_lowercase();
                if seen.insert(keyword.clone()) {
                    result.keywords.push(keyword);
                }
            }
            // Unknown system flags cannot be stored, and `\Recent` is not
            // the client's to set.
            Flag::Extension(_) => {}
        }
    }
    result
}

fn path(part: Option<&Part>) -> Vec<u32> {
    part.map(|part| part.0.as_ref().iter().map(|n| n.get()).collect())
        .unwrap_or_default()
}

fn names(fields: &[AString<'_>]) -> Vec<String> {
    fields.iter().filter_map(text).collect()
}

fn section(value: Option<&WireSection<'_>>) -> Section {
    let (path, kind) = match value {
        None => (Vec::new(), SectionKind::Full),
        Some(WireSection::Part(part)) => (path(Some(part)), SectionKind::Full),
        Some(WireSection::Header(part)) => (path(part.as_ref()), SectionKind::Header),
        Some(WireSection::HeaderFields(part, fields)) => (
            path(part.as_ref()),
            SectionKind::HeaderFields(names(fields.as_ref())),
        ),
        Some(WireSection::HeaderFieldsNot(part, fields)) => (
            path(part.as_ref()),
            SectionKind::HeaderFieldsNot(names(fields.as_ref())),
        ),
        Some(WireSection::Text(part)) => (path(part.as_ref()), SectionKind::Text),
        Some(WireSection::Mime(part)) => (path(Some(part)), SectionKind::Mime),
    };
    Section { path, kind }
}

fn part_path(section: &[NonZeroU32]) -> Vec<u32> {
    section.iter().map(|n| n.get()).collect()
}

/// `None` for an item this crate does not know, which makes the command
/// BAD: answering without it would send a FETCH response that leaves out
/// what was asked, or, if nothing else was asked, the invalid `FETCH ()`.
fn fetch_item(item: &MessageDataItemName<'_>) -> Option<FetchItem> {
    Some(match item {
        MessageDataItemName::Flags => FetchItem::Flags,
        MessageDataItemName::Uid => FetchItem::Uid,
        MessageDataItemName::InternalDate => FetchItem::InternalDate,
        MessageDataItemName::Rfc822Size => FetchItem::Size,
        MessageDataItemName::Envelope => FetchItem::Envelope,
        MessageDataItemName::Body => FetchItem::Structure(false),
        MessageDataItemName::BodyStructure => FetchItem::Structure(true),
        MessageDataItemName::BodyExt {
            section: s,
            partial,
            peek,
        } => FetchItem::Body {
            section: section(s.as_ref()),
            partial: partial.map(|(start, len)| (start, len.get())),
            peek: *peek,
        },
        MessageDataItemName::Rfc822 => FetchItem::Rfc822,
        MessageDataItemName::Rfc822Header => FetchItem::Rfc822Header,
        MessageDataItemName::Rfc822Text => FetchItem::Rfc822Text,
        MessageDataItemName::ModSeq => FetchItem::ModSeq,
        MessageDataItemName::Binary {
            section,
            partial,
            peek,
        } => FetchItem::Binary {
            section: part_path(section),
            partial: partial.map(|(start, len)| (start, len.get())),
            peek: *peek,
        },
        MessageDataItemName::BinarySize { section } => FetchItem::BinarySize(part_path(section)),
        // Every item the codec reads today is mapped above; one that a
        // later codec, or a feature turned on, adds is refused until it is.
        #[allow(unreachable_patterns)]
        _ => return None,
    })
}

/// A search date as days since 1970-01-01. The codec's date prints as
/// `YYYY-MM-DD`; `time` does the calendar arithmetic.
fn day(date: &imap_codec::imap_types::datetime::NaiveDate) -> Option<i64> {
    let text = date.as_ref().to_string();
    let mut parts = text.splitn(3, '-');
    let year: i32 = parts.next()?.parse().ok()?;
    let month: u8 = parts.next()?.parse().ok()?;
    let day: u8 = parts.next()?.parse().ok()?;
    let date =
        time::Date::from_calendar_date(year, time::Month::try_from(month).ok()?, day).ok()?;
    Some(i64::from(
        date.to_julian_day() - time::OffsetDateTime::UNIX_EPOCH.date().to_julian_day(),
    ))
}

/// A search string. With the charsets this server accepts (US-ASCII and
/// UTF-8) it must be UTF-8; anything else makes the command BAD.
fn search_text(value: &AString<'_>) -> Option<String> {
    text(value)
}

/// `None` if the key is malformed (a search string that is not UTF-8).
fn search_key(key: &WireKey<'_>) -> Option<SearchKey> {
    let date = |date, make: fn(i64) -> SearchKey| day(date).map_or(SearchKey::Unsupported, make);
    Some(match key {
        WireKey::All => SearchKey::All,
        WireKey::Answered => SearchKey::Answered,
        WireKey::Deleted => SearchKey::Deleted,
        WireKey::Draft => SearchKey::Draft,
        WireKey::Flagged => SearchKey::Flagged,
        WireKey::Seen => SearchKey::Seen,
        WireKey::Unanswered => SearchKey::Unanswered,
        WireKey::Undeleted => SearchKey::Undeleted,
        WireKey::Undraft => SearchKey::Undraft,
        WireKey::Unflagged => SearchKey::Unflagged,
        WireKey::Unseen => SearchKey::Unseen,
        WireKey::Keyword(atom) => SearchKey::Keyword(atom.as_ref().to_ascii_lowercase()),
        WireKey::Unkeyword(atom) => SearchKey::Unkeyword(atom.as_ref().to_ascii_lowercase()),
        WireKey::Larger(size) => SearchKey::Larger(u64::from(*size)),
        WireKey::Smaller(size) => SearchKey::Smaller(u64::from(*size)),
        WireKey::Before(d) => date(d, SearchKey::Before),
        WireKey::On(d) => date(d, SearchKey::On),
        WireKey::Since(d) => date(d, SearchKey::Since),
        WireKey::SentBefore(d) => date(d, SearchKey::SentBefore),
        WireKey::SentOn(d) => date(d, SearchKey::SentOn),
        WireKey::SentSince(d) => date(d, SearchKey::SentSince),
        WireKey::From(value) => SearchKey::From(search_text(value)?),
        WireKey::To(value) => SearchKey::To(search_text(value)?),
        WireKey::Cc(value) => SearchKey::Cc(search_text(value)?),
        WireKey::Bcc(value) => SearchKey::Bcc(search_text(value)?),
        WireKey::Subject(value) => SearchKey::Subject(search_text(value)?),
        WireKey::Header(name, value) => SearchKey::Header(search_text(name)?, search_text(value)?),
        WireKey::Body(value) => SearchKey::Body(search_text(value)?),
        WireKey::Text(value) => SearchKey::Text(search_text(value)?),
        WireKey::New => SearchKey::New,
        WireKey::Old => SearchKey::Old,
        WireKey::Recent => SearchKey::Recent,
        WireKey::SequenceSet(set) => SearchKey::Seq(num_set(set)),
        WireKey::Uid(set) => SearchKey::Uid(num_set(set)),
        WireKey::And(keys) => SearchKey::And(search_keys(keys.as_ref())?),
        WireKey::Or(a, b) => SearchKey::Or(Box::new(search_key(a)?), Box::new(search_key(b)?)),
        WireKey::Not(inner) => SearchKey::Not(Box::new(search_key(inner)?)),
        WireKey::ModSequence { modseq, .. } => SearchKey::ModSeq(*modseq),
        // Extension keys (WITHIN's OLDER and YOUNGER) exist only when the
        // codec is built with those features; they are refused rather than
        // guessed at.
        #[allow(unreachable_patterns)]
        _ => SearchKey::Unsupported,
    })
}

fn search_keys(keys: &[WireKey<'_>]) -> Option<Vec<SearchKey>> {
    keys.iter().map(search_key).collect()
}

/// `None` if the parameters are contradictory (QRESYNC given twice).
fn select(name: &Mailbox<'_>, read_only: bool, parameters: &[SelectParameter]) -> Option<Command> {
    let mut condstore = false;
    let mut qresync = None;
    for parameter in parameters {
        match parameter {
            SelectParameter::CondStore => condstore = true,
            SelectParameter::QResync {
                uid_validity,
                mod_sequence_value,
                known_uids,
                ..
            } => {
                if qresync.is_some() {
                    return None;
                }
                qresync = Some(QResync {
                    uidvalidity: uid_validity.get(),
                    modseq: mod_sequence_value.get(),
                    known_uids: known_uids.as_ref().map(num_set),
                });
            }
        }
    }
    Some(Command::Select {
        mailbox: mailbox(name)?,
        read_only,
        condstore,
        qresync,
    })
}

pub(crate) fn convert(body: CommandBody<'_>) -> Option<Command> {
    Some(match body {
        CommandBody::Capability => Command::Capability,
        CommandBody::Noop => Command::Noop,
        CommandBody::Logout => Command::Logout,
        CommandBody::StartTLS => Command::StartTls,
        CommandBody::Login { username, password } => Command::Login {
            user: text(&username)?,
            password: text(password.declassify())?,
        },
        CommandBody::Authenticate {
            mechanism,
            initial_response,
        } => Command::Authenticate {
            mechanism: mechanism.as_ref().to_ascii_uppercase(),
            initial: initial_response.map(|data| data.declassify().to_vec()),
        },
        CommandBody::Select {
            mailbox: name,
            parameters,
        } => select(&name, false, &parameters)?,
        CommandBody::Examine {
            mailbox: name,
            parameters,
        } => select(&name, true, &parameters)?,
        CommandBody::Unselect => Command::Unselect,
        CommandBody::Close => Command::Close,
        CommandBody::Check => Command::Check,
        CommandBody::Expunge => Command::Expunge { uids: None },
        CommandBody::ExpungeUid { sequence_set } => Command::Expunge {
            uids: Some(SeqSet::Set(num_set(&sequence_set))),
        },
        CommandBody::List {
            reference,
            mailbox_wildcard,
        } => Command::List {
            reference: mailbox(&reference)?,
            patterns: vec![pattern(&mailbox_wildcard)?],
            lsub: false,
            extended: None,
        },
        CommandBody::Lsub {
            reference,
            mailbox_wildcard,
        } => Command::List {
            reference: mailbox(&reference)?,
            patterns: vec![pattern(&mailbox_wildcard)?],
            lsub: true,
            extended: None,
        },
        CommandBody::Status {
            mailbox: name,
            item_names,
        } => Command::Status {
            mailbox: mailbox(&name)?,
            items: item_names
                .iter()
                .filter_map(|item| match item {
                    StatusDataItemName::Messages => Some(StatusItem::Messages),
                    StatusDataItemName::Recent => Some(StatusItem::Recent),
                    StatusDataItemName::UidNext => Some(StatusItem::UidNext),
                    StatusDataItemName::UidValidity => Some(StatusItem::UidValidity),
                    StatusDataItemName::Unseen => Some(StatusItem::Unseen),
                    StatusDataItemName::HighestModSeq => Some(StatusItem::HighestModSeq),
                    _ => None,
                })
                .collect(),
        },
        CommandBody::Append {
            mailbox: name,
            flags,
            date,
            message,
        } => Command::Append {
            mailbox: mailbox(&name)?,
            flags: store_flags(&flags),
            date: date.map(|date| date.as_ref().timestamp()),
            message: match &message {
                LiteralOrLiteral8::Literal(literal) => literal.as_ref().to_vec(),
                // A `~{n}` message is RFC 3516's APPEND, which IMAP4rev2
                // leaves out (RFC 9051 Appendix B: its `append` takes a
                // `literal`). It comes with the BINARY capability, which
                // this server does not announce, so it is a syntax error.
                LiteralOrLiteral8::Literal8(_) => return None,
            },
        },
        CommandBody::Fetch {
            sequence_set,
            macro_or_item_names,
            uid,
            modifiers,
        } => {
            let mut changed_since = None;
            let mut vanished = false;
            for modifier in &modifiers {
                match modifier {
                    FetchModifier::ChangedSince(value) => changed_since = Some(value.get()),
                    FetchModifier::Vanished => vanished = true,
                }
            }
            let items = match &macro_or_item_names {
                MacroOrMessageDataItemNames::Macro(m) => {
                    m.expand().iter().map(fetch_item).collect::<Option<_>>()?
                }
                MacroOrMessageDataItemNames::MessageDataItemNames(items) => {
                    items.iter().map(fetch_item).collect::<Option<_>>()?
                }
            };
            Command::Fetch {
                set: SeqSet::Set(num_set(&sequence_set)),
                items,
                uid,
                changed_since,
                vanished,
            }
        }
        CommandBody::Store {
            sequence_set,
            kind,
            response,
            flags,
            uid,
            modifiers,
        } => Command::Store {
            set: SeqSet::Set(num_set(&sequence_set)),
            kind: match kind {
                StoreType::Add => StoreKind::Add,
                StoreType::Remove => StoreKind::Remove,
                StoreType::Replace => StoreKind::Replace,
            },
            flags: store_flags(&flags),
            silent: matches!(response, StoreResponse::Silent),
            uid,
            unchanged_since: modifiers
                .iter()
                .map(|StoreModifier::UnchangedSince(value)| *value)
                .next(),
        },
        CommandBody::Search {
            charset,
            criteria,
            uid,
        } => Command::Search {
            charset: charset.map(|charset| charset.as_ref().to_owned()),
            keys: search_keys(criteria.as_ref())?,
            uid,
            ret: None,
        },
        CommandBody::Id { .. } => Command::Id,
        CommandBody::Namespace => Command::Namespace,
        CommandBody::Subscribe { mailbox: name } => Command::Subscribe {
            mailbox: mailbox(&name)?,
            subscribe: true,
        },
        CommandBody::Unsubscribe { mailbox: name } => Command::Subscribe {
            mailbox: mailbox(&name)?,
            subscribe: false,
        },
        CommandBody::Copy {
            sequence_set,
            mailbox: name,
            uid,
        } => Command::Copy {
            set: SeqSet::Set(num_set(&sequence_set)),
            mailbox: mailbox(&name)?,
            uid,
        },
        CommandBody::Move {
            sequence_set,
            mailbox: name,
            uid,
        } => Command::Move {
            set: SeqSet::Set(num_set(&sequence_set)),
            mailbox: mailbox(&name)?,
            uid,
        },
        CommandBody::Create { mailbox: name } => Command::Create {
            mailbox: mailbox(&name)?,
        },
        CommandBody::Delete { mailbox: name } => Command::Delete {
            mailbox: mailbox(&name)?,
        },
        CommandBody::Rename { from, to } => Command::Rename {
            from: mailbox(&from)?,
            to: mailbox(&to)?,
        },
        CommandBody::Idle => Command::Idle,
        CommandBody::Enable { capabilities } => Command::Enable {
            capabilities: capabilities
                .as_ref()
                .iter()
                .map(|capability| capability.to_string().to_ascii_uppercase())
                .collect(),
        },
        _ => Command::Unsupported,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn events(input: &[u8]) -> Vec<Event> {
        let mut decoder = Decoder::new(1024);
        decoder.push(input);
        std::iter::from_fn(|| decoder.next_event()).collect()
    }

    fn command(input: &str) -> Command {
        match events(input.as_bytes()).pop() {
            Some(Event::Command(tagged)) => tagged.command,
            other => panic!("{input}: {other:?}"),
        }
    }

    #[test]
    fn decodes_login() {
        assert_eq!(
            command("a LOGIN ana \"pa ss\"\r\n"),
            Command::Login {
                user: "ana".into(),
                password: "pa ss".into()
            }
        );
    }

    #[test]
    fn inbox_is_case_insensitive() {
        assert_eq!(
            command("a SELECT inbox\r\n"),
            Command::Select {
                mailbox: "INBOX".into(),
                read_only: false,
                condstore: false,
                qresync: None,
            }
        );
    }

    #[test]
    fn decodes_uid_fetch_like_thunderbird() {
        let Command::Fetch {
            set, items, uid, ..
        } = command(
            "a UID FETCH 1:* (UID RFC822.SIZE FLAGS BODY.PEEK[HEADER.FIELDS (From To)])\r\n",
        )
        else {
            panic!()
        };
        assert!(uid);
        assert_eq!(
            set,
            SeqSet::Set(NumSet(vec![(Bound::Value(1), Bound::Star)]))
        );
        assert!(items.contains(&FetchItem::Size));
        assert!(items.contains(&FetchItem::Body {
            section: Section {
                path: vec![],
                kind: SectionKind::HeaderFields(vec!["From".into(), "To".into()]),
            },
            partial: None,
            peek: true,
        }));
    }

    #[test]
    fn fetch_keeps_every_item_it_reads() {
        // RFC 9051 6.4.5; each used to be dropped, so `FETCH 1 (BINARY[1])`
        // was answered `* 1 FETCH ()`.
        let Command::Fetch { items, .. } = command(
            "a FETCH 1 (BINARY[1] BINARY.PEEK[1.2]<0.10> BINARY.SIZE[2] binary.peek[] FLAGS)\r\n",
        ) else {
            panic!()
        };
        assert_eq!(
            items,
            vec![
                FetchItem::Binary {
                    section: vec![1],
                    partial: None,
                    peek: false,
                },
                FetchItem::Binary {
                    section: vec![1, 2],
                    partial: Some((0, 10)),
                    peek: true,
                },
                FetchItem::BinarySize(vec![2]),
                FetchItem::Binary {
                    section: vec![],
                    partial: None,
                    peek: true,
                },
                FetchItem::Flags,
            ]
        );
        // An item that is not mapped would make the command BAD; none of
        // what Thunderbird, Apple Mail, Outlook or imaplib send is.
        for (fetch, count) in [
            (
                "UID FETCH 1:* (UID RFC822.SIZE FLAGS BODY.PEEK[HEADER.FIELDS \
                 (From To Cc Bcc Subject Date Message-ID Priority X-Priority \
                 References Newsgroups In-Reply-To Content-Type Reply-To)])",
                4,
            ),
            ("UID FETCH 1:* (FLAGS) (CHANGEDSINCE 7)", 1),
            ("UID FETCH 5 (UID RFC822.SIZE BODY.PEEK[])", 3),
            (
                "UID FETCH 1:* (INTERNALDATE UID RFC822.SIZE FLAGS MODSEQ \
                 BODY.PEEK[HEADER.FIELDS (date subject from to cc message-id \
                 in-reply-to references content-type x-priority list-id)])",
                6,
            ),
            (
                "UID FETCH 9 (BODYSTRUCTURE BODY.PEEK[1.MIME] BODY.PEEK[1]<0.4096>)",
                3,
            ),
            (
                "UID FETCH 1:* (UID FLAGS RFC822.SIZE BODY.PEEK[HEADER] INTERNALDATE)",
                5,
            ),
            (
                "FETCH 1:* (FLAGS INTERNALDATE RFC822.SIZE ENVELOPE BODY)",
                5,
            ),
            (
                "FETCH 1 (RFC822 RFC822.HEADER RFC822.TEXT BODY[TEXT]<0.2048>)",
                4,
            ),
            (
                "FETCH 1 (BODY[2.HEADER.FIELDS.NOT (Received)] BODY[3.TEXT])",
                2,
            ),
            ("FETCH 1:2 ALL", 4),
            ("FETCH 1 FULL", 5),
            ("FETCH 1 UID", 1),
        ] {
            match command(&format!("a {fetch}\r\n")) {
                Command::Fetch { items, .. } => assert_eq!(items.len(), count, "{fetch}"),
                other => panic!("{fetch}: {other:?}"),
            }
        }
    }

    #[test]
    fn append_with_a_literal8_is_bad() {
        // RFC 9051 Appendix B: IMAP4rev2 takes BINARY's FETCH items but not
        // its APPEND, which needs the BINARY capability.
        assert_eq!(
            events(b"a APPEND INBOX ~{5}\r\nhello\r\n"),
            vec![Event::SendContinuation, Event::Bad { tag: "a".into() }]
        );
        assert_eq!(
            events(b"a APPEND INBOX (\\Seen) ~{3+}\r\nh\x00i\r\n"),
            vec![Event::Bad { tag: "a".into() }]
        );
        assert!(matches!(
            events(b"a APPEND INBOX {5}\r\nhello\r\n").as_slice(),
            [
                Event::SendContinuation,
                Event::Command(Tagged {
                    command: Command::Append { .. },
                    ..
                })
            ]
        ));
    }

    /// Many distinct keywords take linear time: they used to be compared
    /// with every one kept before them, before login too.
    #[test]
    fn store_keywords_are_kept_once_in_linear_time() {
        let n = 40_000;
        let keywords: Vec<String> = (0..n).map(|i| format!("k{i}")).collect();
        let line = format!(
            "a STORE $ +FLAGS (K1 {} k0 \\Seen K{})\r\n",
            keywords.join(" "),
            n - 1
        );
        for line in [line.clone(), line.replacen('$', "1", 1)] {
            let mut decoder = Decoder::new(4 * 1024 * 1024);
            decoder.push(line.as_bytes());
            let started = std::time::Instant::now();
            let Some(Event::Command(Tagged {
                command: Command::Store { flags: got, .. },
                ..
            })) = decoder.next_event()
            else {
                panic!("not a STORE")
            };
            let elapsed = started.elapsed();
            let mut expected = vec!["k1".to_owned(), "k0".to_owned()];
            expected.extend(keywords[2..].iter().cloned());
            assert_eq!(got.keywords, expected);
            assert_eq!(got.sys, flags::SEEN);
            assert!(elapsed < std::time::Duration::from_secs(2), "{elapsed:?}");
        }
    }

    #[test]
    fn expands_fetch_macros() {
        let Command::Fetch { items, .. } = command("a FETCH 1 FAST\r\n") else {
            panic!()
        };
        assert_eq!(items.len(), 3);
    }

    #[test]
    fn sync_literal_asks_for_continuation_then_completes() {
        let mut decoder = Decoder::new(1024);
        decoder.push(b"a LOGIN {3}\r\n");
        assert_eq!(decoder.next_event(), Some(Event::SendContinuation));
        decoder.push(b"ana x\r\n");
        assert_eq!(
            decoder.next_event(),
            Some(Event::Command(Tagged {
                tag: "a".into(),
                command: Command::Login {
                    user: "ana".into(),
                    password: "x".into()
                },
            }))
        );
    }

    #[test]
    fn oversized_literal_is_rejected_without_reading_it() {
        let got = events(b"a1 APPEND INBOX {999999}\r\n");
        assert_eq!(got, vec![Event::Bad { tag: "a1".into() }]);
    }

    fn noop(tag: &str) -> Event {
        Event::Command(Tagged {
            tag: tag.into(),
            command: Command::Noop,
        })
    }

    /// Every event until the decoder needs more input.
    fn drain(decoder: &mut Decoder) -> Vec<Event> {
        std::iter::from_fn(|| decoder.next_event()).collect()
    }

    /// What the decoder is told before the input: nothing, for a command,
    /// or that a SASL response or DONE comes next.
    type Setup = fn(&mut Decoder);

    /// The events for `input` with a limit of `limit` octets, the decoder
    /// first set up by `state`.
    fn events_at(limit: u32, state: Setup, input: &[u8]) -> (Decoder, Vec<Event>) {
        let mut decoder = Decoder::new(limit);
        state(&mut decoder);
        decoder.push(input);
        let events = drain(&mut decoder);
        (decoder, events)
    }

    /// What literals hide: a command, DONE, a SASL response decoding to
    /// `evil`, and a command that announces a literal of its own. Each line
    /// would do harm in one of the decoder's states.
    const HIDDEN: &[u8] = b"evil LOGOUT\r\nDONE\r\nZXZpbA==\r\nevil APPEND INBOX {5+}\r\n";

    /// A message's content is often someone else's choice. Each literal
    /// here hides [`HIDDEN`] and is over the limit of 40, which every line
    /// before it fits: none of it may be decoded, in any state.
    #[test]
    fn nonsync_literal_over_the_limit_ends_decoding_unread() {
        let none: Setup = |_| {};
        let n = HIDDEN.len();
        assert!(n > 40);
        let cases: [(&str, Setup, String); 9] = [
            ("a command", none, format!("a APPEND INBOX {{{n}+}}\r\n")),
            ("no tag", none, format!("{{{n}+}}\r\n")),
            ("LF alone", none, format!("a APPEND INBOX {{{n}+}}\n")),
            ("literal8", none, format!("a APPEND INBOX ~{{{n}+}}\r\n")),
            (
                "a second literal",
                none,
                format!("a LOGIN {{3+}}\r\nana {{{n}+}}\r\n"),
            ),
            (
                "the largest count",
                none,
                format!("a APPEND INBOX {{{}+}}\r\n", u32::MAX),
            ),
            (
                "a count past 32 bits",
                none,
                format!("a APPEND INBOX {{{}+}}\r\n", u64::from(u32::MAX) + 1),
            ),
            (
                "a SASL response",
                Decoder::expect_auth_data,
                format!("bGVnaXQ= {{{n}+}}\r\n"),
            ),
            (
                "idling",
                Decoder::expect_idle_done,
                format!("DONE {{{n}+}}\r\n"),
            ),
        ];
        for (name, state, head) in cases {
            let input = [head.as_bytes(), HIDDEN, b"\r\n"].concat();
            let (mut decoder, got) = events_at(40, state, &input);
            assert_eq!(got, vec![Event::TooLarge], "{name}");
            // Nothing more, whatever arrives.
            decoder.push(b"c LOGOUT\r\n");
            assert_eq!(decoder.next_event(), None, "{name}");
        }
    }

    #[test]
    fn nonsync_literal_over_the_limit_ends_a_pipeline() {
        // What came before it is decoded; nothing after it is, not even the
        // client's own next command.
        let head = format!("z NOOP\r\na APPEND INBOX {{{}+}}\r\n", HIDDEN.len());
        let input = [head.as_bytes(), HIDDEN, b"\r\nc NOOP\r\n"].concat();
        let (_, got) = events_at(40, |_| {}, &input);
        assert_eq!(got, vec![noop("z"), Event::TooLarge]);

        // Within the limit, a literal is data and the pipeline goes on.
        let (_, got) = events_at(
            1024,
            |_| {},
            b"a LOGIN {3+}\r\nana {8+}\r\nb LOGOUT\r\nc NOOP\r\n",
        );
        let login = Command::Login {
            user: "ana".into(),
            password: "b LOGOUT".into(),
        };
        assert_eq!(
            got,
            vec![
                Event::Command(Tagged {
                    tag: "a".into(),
                    command: login,
                }),
                noop("c"),
            ]
        );
    }

    /// A command is taken only if it can end within the limit, so a literal
    /// needs room for its octets and for the CRLF that must follow them.
    /// With a limit of 64, `a APPEND INBOX {41}\r\n` takes 21 octets and
    /// leaves room for exactly 41; the line of `{40+}` is one octet longer.
    #[test]
    fn a_literal_is_taken_only_if_the_command_can_end_within_the_limit() {
        let append = |octets: &[u8]| {
            Event::Command(Tagged {
                tag: "a".into(),
                command: Command::Append {
                    mailbox: "INBOX".into(),
                    flags: Flags::default(),
                    date: None,
                    message: octets.to_vec(),
                },
            })
        };
        let octets = [b'x'; 41];

        // A command of exactly the limit is decoded.
        let (mut decoder, got) = events_at(64, |_| {}, b"a APPEND INBOX {41}\r\n");
        assert_eq!(got, vec![Event::SendContinuation]);
        decoder.push(&octets);
        decoder.push(b"\r\nb NOOP\r\n");
        assert_eq!(drain(&mut decoder), vec![append(&octets), noop("b")]);
        let input = [
            b"a APPEND INBOX {40+}\r\n".as_slice(),
            &octets[..40],
            b"\r\nb NOOP\r\n",
        ]
        .concat();
        let (_, got) = events_at(64, |_| {}, &input);
        assert_eq!(got, vec![append(&octets[..40]), noop("b")]);

        // One octet more is refused as it is announced: synchronizing,
        // without a continuation, so the client sends its next command
        // instead of the literal; non-synchronizing, by ending decoding
        // before any of the octets that follow arrive.
        let (mut decoder, got) = events_at(64, |_| {}, b"a APPEND INBOX {42}\r\n");
        assert_eq!(got, vec![Event::Bad { tag: "a".into() }]);
        decoder.push(b"b NOOP\r\n");
        assert_eq!(drain(&mut decoder), vec![noop("b")]);
        let (mut decoder, got) = events_at(64, |_| {}, b"a APPEND INBOX {41+}\r\n");
        assert_eq!(got, vec![Event::TooLarge]);
        decoder.push(&octets);
        decoder.push(b"\r\nb NOOP\r\n");
        assert_eq!(decoder.next_event(), None);
    }

    /// A non-synchronizing literal the command has no room for ends
    /// decoding as it is announced, though it fits the limit on its own: a
    /// literal of exactly the limit, or literals that fit one by one but
    /// not together. A command that grows past the limit in the line that
    /// ends it ends decoding too, once that line is in.
    #[test]
    fn a_command_that_cannot_fit_ends_decoding() {
        let hidden = b"b LOGOUT\r\n".repeat(7);
        let cases: [(&str, Vec<u8>, Vec<u8>); 3] = [
            (
                "a literal of exactly the limit",
                b"a APPEND INBOX {64+}\r\n".to_vec(),
                [&hidden[..64], b"\r\n"].concat(),
            ),
            (
                "literals too large together",
                [
                    b"a LOGIN {30+}\r\n".as_slice(),
                    &hidden[..30],
                    b" {30+}\r\n",
                ]
                .concat(),
                [&hidden[..30], b"\r\n"].concat(),
            ),
            (
                "the last line",
                [b"a LOGIN {3+}\r\nana ".as_slice(), &[b'x'; 60], b"\r\n"].concat(),
                Vec::new(),
            ),
        ];
        for (name, head, rest) in cases {
            let (mut decoder, got) = events_at(64, |_| {}, &head);
            assert_eq!(got, vec![Event::TooLarge], "{name}");
            decoder.push(&rest);
            decoder.push(b"c NOOP\r\n");
            assert_eq!(decoder.next_event(), None, "{name}");
        }
    }

    /// A synchronizing literal the command has no room for is refused
    /// with no continuation, and RFC 9051 2.2.1 has the client send none of
    /// the command after that: the next line is the client's next command,
    /// whatever was going on, with a tag or without.
    #[test]
    fn sync_literal_without_room_is_refused_and_the_next_command_decodes() {
        let none: Setup = |_| {};
        let bad = || Event::Bad { tag: "a".into() };
        // With the limit of 40, `a APPEND INBOX {17}\r\n` would just fit.
        let cases: [(&str, Setup, &[u8], Event); 11] = [
            ("over the limit", none, b"a APPEND INBOX {50}\r\n", bad()),
            (
                "of exactly the limit",
                none,
                b"a APPEND INBOX {40}\r\n",
                bad(),
            ),
            (
                "one octet past the room",
                none,
                b"a APPEND INBOX {18}\r\n",
                bad(),
            ),
            (
                "a second literal",
                none,
                b"a LOGIN {3+}\r\nana {50}\r\n",
                bad(),
            ),
            (
                "a second literal without room",
                none,
                b"a LOGIN {3+}\r\nana {20}\r\n",
                bad(),
            ),
            (
                "a line past the limit",
                none,
                b"a LOGIN {20+}\r\nxxxxxxxxxxxxxxxxxxxx {1}\r\n",
                bad(),
            ),
            (
                "a count past 32 bits",
                none,
                b"a APPEND INBOX {4294967296}\r\n",
                bad(),
            ),
            ("no tag", none, b"{50}\r\n", Event::Malformed),
            ("no tag, no room", none, b"{33}\r\n", Event::Malformed),
            (
                "a SASL response",
                Decoder::expect_auth_data,
                b"bGVnaXQ= {30}\r\n",
                Event::AuthCancelled,
            ),
            (
                "idling",
                Decoder::expect_idle_done,
                b"DONE {30}\r\n",
                Event::IdleInvalid,
            ),
        ];
        for (name, state, head, refusal) in cases {
            let input = [head, b"b NOOP\r\n"].concat();
            let (_, got) = events_at(40, state, &input);
            assert_eq!(got, vec![refusal, noop("b")], "{name}");
        }
    }

    /// A small deterministic generator: every run is the same.
    struct Lcg(u64);

    impl Lcg {
        fn below(&mut self, n: usize) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((self.0 >> 33) % n as u64) as usize
        }
    }

    #[derive(Clone, Copy)]
    enum Reading {
        Command,
        Sasl,
        Idle,
    }

    struct Literal {
        sync: bool,
        /// Announced with a count past 32 bits; `octets` is what the client
        /// sends of it before it notices the connection is gone.
        uncountable: bool,
        octets: Vec<u8>,
    }

    impl Literal {
        /// Most fit, so that runs go on past a refusal; the rest are where
        /// the room left by the lines around them ends, at the limit, just
        /// past it or anywhere up to twice it.
        fn random(rng: &mut Lcg, limit: usize) -> Self {
            let length = match rng.below(12) {
                0..=5 => rng.below(limit / 3),
                6 | 7 => limit - 8 - rng.below(24),
                8 => limit - 1,
                9 => limit,
                10 => limit + 1,
                _ => rng.below(2 * limit),
            };
            Self {
                sync: rng.below(2) == 0,
                uncountable: rng.below(16) == 0,
                octets: HIDDEN.iter().copied().cycle().take(length).collect(),
            }
        }

        fn announcement(&self, eight: bool) -> String {
            let count = if self.uncountable {
                (u64::from(u32::MAX) + 1).to_string()
            } else {
                self.octets.len().to_string()
            };
            let tilde = if eight { "~" } else { "" };
            let plus = if self.sync { "" } else { "+" };
            format!("{tilde}{{{count}{plus}}}")
        }

        fn text(&self) -> String {
            String::from_utf8(self.octets.clone()).unwrap()
        }
    }

    /// A line of a client message and the literal it announces, if any.
    struct Part {
        line: Vec<u8>,
        literal: Option<Literal>,
    }

    impl Part {
        fn new(line: String, literal: Option<Literal>) -> Self {
            Self {
                line: line.into_bytes(),
                literal,
            }
        }
    }

    struct Message {
        parts: Vec<Part>,
        /// The event for the whole message, if it fits.
        decoded: Event,
        /// The event that refuses a synchronizing literal in it.
        refused: Event,
        /// What the decoder reads after the message, if it was decoded.
        then: Reading,
    }

    /// A random message of a client that keeps the protocol, for what the
    /// decoder is reading.
    fn random_message(rng: &mut Lcg, reading: Reading, tag: &str, limit: usize) -> Message {
        let decoded = |command| {
            Event::Command(Tagged {
                tag: tag.into(),
                command,
            })
        };
        let mut message = Message {
            parts: Vec::new(),
            decoded: noop(tag),
            refused: Event::Bad { tag: tag.into() },
            then: Reading::Command,
        };
        match (reading, rng.below(5)) {
            (Reading::Command, 0) => {
                message.parts = vec![Part::new(format!("{tag} NOOP\r\n"), None)]
            }
            (Reading::Command, 1) => {
                let literal = Literal::random(rng, limit);
                let eight = rng.below(4) == 0;
                let line = format!("{tag} APPEND INBOX {}\r\n", literal.announcement(eight));
                // A literal8 is framed as any literal, and the APPEND it
                // ends is BAD once read: see `append_with_a_literal8_is_bad`.
                message.decoded = if eight {
                    Event::Bad { tag: tag.into() }
                } else {
                    decoded(Command::Append {
                        mailbox: "INBOX".into(),
                        flags: Flags::default(),
                        date: None,
                        message: literal.octets.clone(),
                    })
                };
                message.parts = vec![
                    Part::new(line, Some(literal)),
                    Part::new("\r\n".into(), None),
                ];
            }
            (Reading::Command, 2) => {
                let (user, password) = (Literal::random(rng, limit), Literal::random(rng, limit));
                let first = format!("{tag} LOGIN {}\r\n", user.announcement(false));
                let second = format!(" {}\r\n", password.announcement(false));
                message.decoded = decoded(Command::Login {
                    user: user.text(),
                    password: password.text(),
                });
                message.parts = vec![
                    Part::new(first, Some(user)),
                    Part::new(second, Some(password)),
                    Part::new("\r\n".into(), None),
                ];
            }
            (Reading::Command, 3) => {
                message.parts = vec![Part::new(format!("{tag} AUTHENTICATE PLAIN\r\n"), None)];
                message.decoded = decoded(Command::Authenticate {
                    mechanism: "PLAIN".into(),
                    initial: None,
                });
                message.then = Reading::Sasl;
            }
            (Reading::Command, _) => {
                message.parts = vec![Part::new(format!("{tag} IDLE\r\n"), None)];
                message.decoded = decoded(Command::Idle);
                message.then = Reading::Idle;
            }
            // `bGVnaXQ=` is `legit`; no SASL response or DONE has a literal.
            (Reading::Sasl, choice) => {
                message.refused = Event::AuthCancelled;
                message.decoded = Event::AuthData(b"legit".to_vec());
                message.parts = vec![Part::new("bGVnaXQ=\r\n".into(), None)];
                if choice % 2 == 0 {
                    let literal = Literal::random(rng, limit);
                    let line = format!("bGVnaXQ= {}\r\n", literal.announcement(false));
                    message.decoded = Event::AuthCancelled;
                    message.parts = vec![
                        Part::new(line, Some(literal)),
                        Part::new("\r\n".into(), None),
                    ];
                }
            }
            (Reading::Idle, choice) => {
                message.refused = Event::IdleInvalid;
                message.decoded = Event::IdleDone;
                message.parts = vec![Part::new("DONE\r\n".into(), None)];
                if choice % 2 == 0 {
                    let literal = Literal::random(rng, limit);
                    let line = format!("DONE {}\r\n", literal.announcement(false));
                    message.decoded = Event::IdleInvalid;
                    message.parts = vec![
                        Part::new(line, Some(literal)),
                        Part::new("\r\n".into(), None),
                    ];
                }
            }
        }
        message
    }

    /// The events the decoder owes a message, with whether it is still
    /// reading afterwards: everything counts toward the limit, and a
    /// literal is refused when announced unless the command has room for
    /// it and the CRLF that ends the command.
    fn expected(
        parts: &[Part],
        decoded: Event,
        refused: Event,
        limit: usize,
    ) -> (Vec<Event>, bool) {
        let mut events = Vec::new();
        let mut size = 0;
        for part in parts {
            size += part.line.len();
            match &part.literal {
                // The last line, or one the fragmentizer takes for it.
                None if size > limit => events.push(Event::TooLarge),
                None => {
                    events.push(decoded);
                    return (events, true);
                }
                // A count past 32 bits is no announcement to the
                // fragmentizer, which takes the line for the last one.
                Some(literal) if literal.uncountable && (size > limit || !literal.sync) => {
                    events.push(Event::TooLarge)
                }
                Some(literal) if literal.uncountable => {
                    events.push(refused);
                    return (events, true);
                }
                Some(literal) if size + literal.octets.len() + 2 > limit && literal.sync => {
                    events.push(refused);
                    return (events, true);
                }
                Some(literal) if size + literal.octets.len() + 2 > limit => {
                    events.push(Event::TooLarge)
                }
                Some(literal) => {
                    if literal.sync {
                        events.push(Event::SendContinuation);
                    }
                    size += literal.octets.len();
                }
            }
            if events.last() == Some(&Event::TooLarge) {
                return (events, false);
            }
        }
        unreachable!("every message ends with a line")
    }

    /// Hands the decoder what the client sent, in pieces of random size as
    /// a network would, and drives it as the session does.
    fn deliver(decoder: &mut Decoder, sent: &mut Vec<u8>, rng: &mut Lcg, got: &mut Vec<Event>) {
        let mut rest = &sent[..];
        loop {
            while let Some(event) = decoder.next_event() {
                if let Event::Command(Tagged { command, .. }) = &event {
                    match command {
                        Command::Authenticate { initial: None, .. } => decoder.expect_auth_data(),
                        Command::Idle => decoder.expect_idle_done(),
                        _ => {}
                    }
                }
                got.push(event);
            }
            if rest.is_empty() {
                break;
            }
            let piece = 1 + rng.below(rest.len().min(40));
            decoder.push(&rest[..piece]);
            rest = &rest[piece..];
        }
        sent.clear();
    }

    /// A client that keeps the protocol, pipelining all it may, sends
    /// literals around the limit in every state; the decoder must decode
    /// exactly what the client meant as input, and never a literal's octets.
    #[test]
    fn literals_around_the_limit_never_reach_the_input() {
        for seed in 0..1000 {
            let mut rng = Lcg(seed);
            let limit = 48 + rng.below(160);
            let mut decoder = Decoder::new(limit as u32);
            let (mut sent, mut got, mut owed) = (Vec::new(), Vec::new(), Vec::new());
            let (mut reading, mut open) = (Reading::Command, true);
            for n in 0..16 {
                let message = random_message(&mut rng, reading, &format!("t{n}"), limit);
                if open {
                    let (events, still) =
                        expected(&message.parts, message.decoded, message.refused, limit);
                    owed.extend(events);
                    open = still;
                    reading = message.then;
                }
                for part in &message.parts {
                    sent.extend_from_slice(&part.line);
                    let Some(literal) = &part.literal else {
                        break;
                    };
                    if literal.sync {
                        // Sent only once the server asks for it.
                        let before = got.len();
                        deliver(&mut decoder, &mut sent, &mut rng, &mut got);
                        if got.len() == before || got.last() != Some(&Event::SendContinuation) {
                            break;
                        }
                    }
                    sent.extend_from_slice(&literal.octets);
                }
            }
            deliver(&mut decoder, &mut sent, &mut rng, &mut got);
            for event in &got {
                let leaked = match event {
                    Event::Command(Tagged { tag, .. }) | Event::Bad { tag } => {
                        tag.starts_with("evil")
                    }
                    Event::AuthData(data) => data == b"evil",
                    _ => false,
                };
                assert!(
                    !leaked,
                    "seed {seed}: a literal's octets were decoded: {event:?}"
                );
            }
            assert_eq!(got, owed, "seed {seed}, limit {limit}");
        }
    }

    #[test]
    fn garbage_gets_a_tagged_or_untagged_error() {
        assert_eq!(
            events(b"a1 NOTACOMMAND\r\n"),
            vec![Event::Bad { tag: "a1".into() }]
        );
        assert_eq!(events(b"\r\n"), vec![Event::Malformed]);
    }

    #[test]
    fn decodes_flags_and_search() {
        let Command::Store {
            flags: f,
            kind,
            silent,
            ..
        } = command("a UID STORE 3 +FLAGS.SILENT (\\Seen \\Deleted $Forwarded Work work)\r\n")
        else {
            panic!()
        };
        assert_eq!(
            f,
            Flags {
                sys: flags::SEEN,
                deleted: true,
                keywords: vec!["$forwarded".into(), "work".into()],
            }
        );
        assert_eq!(kind, StoreKind::Add);
        assert!(silent);

        let Command::Search { keys, uid, .. } = command("a UID SEARCH UNSEEN NOT DELETED\r\n")
        else {
            panic!()
        };
        assert!(uid);
        assert_eq!(keys.len(), 2);

        // Dates become days since 1970-01-01.
        let Command::Search { keys, .. } =
            command("a SEARCH SINCE 1-Jan-1970 BEFORE 2-Jan-1970 ON 29-Nov-2026 OLD\r\n")
        else {
            panic!()
        };
        assert_eq!(
            keys,
            vec![
                SearchKey::Since(0),
                SearchKey::Before(1),
                SearchKey::On(20_786),
                SearchKey::Old
            ]
        );
    }

    fn search(input: &str) -> (Option<String>, Vec<SearchKey>) {
        match command(input) {
            Command::Search { charset, keys, .. } => (charset, keys),
            other => panic!("{input}: {other:?}"),
        }
    }

    /// Every search key of RFC 3501, with what it decodes to; also read by
    /// the differential tests of `crate::search`.
    pub(crate) fn rfc3501_search_keys() -> Vec<(&'static str, SearchKey)> {
        vec![
            ("ALL", SearchKey::All),
            ("ANSWERED", SearchKey::Answered),
            ("BCC ana", SearchKey::Bcc("ana".into())),
            ("BEFORE 2-Jan-1970", SearchKey::Before(1)),
            ("BODY \"hola mundo\"", SearchKey::Body("hola mundo".into())),
            (
                "CC eva@example.net",
                SearchKey::Cc("eva@example.net".into()),
            ),
            ("DELETED", SearchKey::Deleted),
            ("DRAFT", SearchKey::Draft),
            ("FLAGGED", SearchKey::Flagged),
            ("FROM Eva", SearchKey::From("Eva".into())),
            (
                "HEADER X-Mailer \"\"",
                SearchKey::Header("X-Mailer".into(), String::new()),
            ),
            (
                "HEADER List-Id news",
                SearchKey::Header("List-Id".into(), "news".into()),
            ),
            ("KEYWORD $Junk", SearchKey::Keyword("$junk".into())),
            ("LARGER 100", SearchKey::Larger(100)),
            ("NEW", SearchKey::New),
            ("NOT SEEN", SearchKey::Not(Box::new(SearchKey::Seen))),
            ("OLD", SearchKey::Old),
            ("ON 1-Jan-1970", SearchKey::On(0)),
            (
                "OR SEEN FLAGGED",
                SearchKey::Or(Box::new(SearchKey::Seen), Box::new(SearchKey::Flagged)),
            ),
            ("RECENT", SearchKey::Recent),
            ("SEEN", SearchKey::Seen),
            ("SENTBEFORE 3-Mar-2026", SearchKey::SentBefore(20_515)),
            ("SENTON 2-Mar-2026", SearchKey::SentOn(20_514)),
            ("SENTSINCE 29-Nov-2026", SearchKey::SentSince(20_786)),
            ("SINCE 29-Nov-2026", SearchKey::Since(20_786)),
            ("SMALLER 5", SearchKey::Smaller(5)),
            ("SUBJECT hola", SearchKey::Subject("hola".into())),
            ("TEXT secreto", SearchKey::Text("secreto".into())),
            ("TO ana", SearchKey::To("ana".into())),
            (
                "UID 1:*",
                SearchKey::Uid(NumSet(vec![(Bound::Value(1), Bound::Star)])),
            ),
            ("UNANSWERED", SearchKey::Unanswered),
            ("UNDELETED", SearchKey::Undeleted),
            ("UNDRAFT", SearchKey::Undraft),
            ("UNFLAGGED", SearchKey::Unflagged),
            ("UNKEYWORD Work", SearchKey::Unkeyword("work".into())),
            ("UNSEEN", SearchKey::Unseen),
            (
                "2,4:5",
                SearchKey::Seq(NumSet(vec![
                    (Bound::Value(2), Bound::Value(2)),
                    (Bound::Value(4), Bound::Value(5)),
                ])),
            ),
            (
                "(SEEN FLAGGED)",
                SearchKey::And(vec![SearchKey::Seen, SearchKey::Flagged]),
            ),
        ]
    }

    /// The other SEARCH commands these tests decode, whole; also read by
    /// the differential tests of `crate::search`.
    pub(crate) const SEARCH_COMMANDS: &[&[u8]] = &[
        b"a UID SEARCH UNSEEN NOT DELETED\r\n",
        b"a SEARCH SINCE 1-Jan-1970 BEFORE 2-Jan-1970 ON 29-Nov-2026 OLD\r\n",
        b"a SEARCH CHARSET UTF-8 SUBJECT {8}\r\nCanci\xc3\xb3n\r\n",
        b"a UID SEARCH CHARSET \"iso-8859-1\" ALL\r\n",
        b"a SEARCH CHARSET UTF-8 BODY {2}\r\n\xff\xfe\r\n",
        b"a SEARCH KEYWORD $Junk UNKEYWORD Work\r\n",
        b"a SEARCH MODSEQ \"/flags/\\\\draft\" all 620162338\r\n",
        b"a SEARCH OR NOT MODSEQ 720162338 LARGER 50000\r\n",
    ];

    #[test]
    fn decodes_every_rfc3501_search_key() {
        for (key, expected) in rfc3501_search_keys() {
            let (charset, keys) = search(&format!("a SEARCH {key}\r\n"));
            assert_eq!(charset, None, "{key}");
            assert_eq!(keys, vec![expected], "{key}");
        }
    }

    #[test]
    fn decodes_search_charset_and_utf8_literals() {
        let (charset, keys) = search("a SEARCH CHARSET UTF-8 SUBJECT {8}\r\nCanción\r\n");
        assert_eq!(charset.as_deref(), Some("UTF-8"));
        assert_eq!(keys, vec![SearchKey::Subject("Canción".into())]);

        let (charset, _) = search("a UID SEARCH CHARSET \"iso-8859-1\" ALL\r\n");
        assert_eq!(charset.as_deref(), Some("iso-8859-1"));

        // Not UTF-8: the command is malformed.
        let got = events(b"a SEARCH CHARSET UTF-8 BODY {2}\r\n\xff\xfe\r\n");
        assert_eq!(got.last(), Some(&Event::Bad { tag: "a".into() }));
    }

    #[test]
    fn decodes_organizing_commands() {
        assert_eq!(
            command("a UID MOVE 1:3 Trash\r\n"),
            Command::Move {
                set: SeqSet::Set(NumSet(vec![(Bound::Value(1), Bound::Value(3))])),
                mailbox: "Trash".into(),
                uid: true,
            }
        );
        assert!(matches!(
            command("a COPY 2 \"A&APE-o\"\r\n"),
            Command::Copy { mailbox, uid: false, .. } if mailbox == "Año"
        ));
        assert_eq!(
            command("a CREATE Work/2026\r\n"),
            Command::Create {
                mailbox: "Work/2026".into()
            }
        );
        assert_eq!(
            command("a RENAME Work Job\r\n"),
            Command::Rename {
                from: "Work".into(),
                to: "Job".into()
            }
        );
        assert_eq!(
            command("a DELETE Job\r\n"),
            Command::Delete {
                mailbox: "Job".into()
            }
        );
        assert_eq!(
            command("a UNSUBSCRIBE Job\r\n"),
            Command::Subscribe {
                mailbox: "Job".into(),
                subscribe: false
            }
        );
        let Command::Search { keys, .. } = command("a SEARCH KEYWORD $Junk UNKEYWORD Work\r\n")
        else {
            panic!()
        };
        assert_eq!(
            keys,
            vec![
                SearchKey::Keyword("$junk".into()),
                SearchKey::Unkeyword("work".into())
            ]
        );
    }

    #[test]
    fn decodes_condstore_and_qresync_syntax() {
        // Examples from RFC 7162.
        assert_eq!(
            command("a SELECT INBOX (QRESYNC (67890007 20050715194045000 41,43:211))\r\n"),
            Command::Select {
                mailbox: "INBOX".into(),
                read_only: false,
                condstore: false,
                qresync: Some(QResync {
                    uidvalidity: 67_890_007,
                    modseq: 20_050_715_194_045_000,
                    known_uids: Some(NumSet(vec![
                        (Bound::Value(41), Bound::Value(41)),
                        (Bound::Value(43), Bound::Value(211)),
                    ])),
                }),
            }
        );
        assert!(matches!(
            command("a EXAMINE INBOX (CONDSTORE)\r\n"),
            Command::Select {
                read_only: true,
                condstore: true,
                qresync: None,
                ..
            }
        ));
        assert!(matches!(
            command("a UID FETCH 300:500 (FLAGS) (CHANGEDSINCE 12345 VANISHED)\r\n"),
            Command::Fetch {
                uid: true,
                changed_since: Some(12_345),
                vanished: true,
                ..
            }
        ));
        let Command::Fetch { items, .. } = command("a FETCH 1 (MODSEQ FLAGS)\r\n") else {
            panic!()
        };
        assert_eq!(items, vec![FetchItem::ModSeq, FetchItem::Flags]);
        assert!(matches!(
            command("a STORE 7,5,9 (UNCHANGEDSINCE 320172338) +FLAGS.SILENT (\\Deleted)\r\n"),
            Command::Store {
                silent: true,
                unchanged_since: Some(320_172_338),
                ..
            }
        ));
        let (_, keys) = search("a SEARCH MODSEQ \"/flags/\\\\draft\" all 620162338\r\n");
        assert_eq!(keys, vec![SearchKey::ModSeq(620_162_338)]);
        let (_, keys) = search("a SEARCH OR NOT MODSEQ 720162338 LARGER 50000\r\n");
        assert!(
            matches!(&keys[0], SearchKey::Or(a, _) if **a == SearchKey::Not(Box::new(SearchKey::ModSeq(720_162_338))))
        );
        assert_eq!(
            command("a ENABLE condstore QRESYNC X-UNKNOWN\r\n"),
            Command::Enable {
                capabilities: vec!["CONDSTORE".into(), "QRESYNC".into(), "X-UNKNOWN".into()]
            }
        );
        assert!(matches!(
            command("a STATUS INBOX (HIGHESTMODSEQ)\r\n"),
            Command::Status { items, .. } if items == vec![StatusItem::HighestModSeq]
        ));
    }

    #[test]
    fn idle_ends_with_done_only() {
        let mut decoder = Decoder::new(1024);
        decoder.push(b"a IDLE\r\n");
        assert_eq!(
            decoder.next_event(),
            Some(Event::Command(Tagged {
                tag: "a".into(),
                command: Command::Idle
            }))
        );
        decoder.expect_idle_done();
        decoder.push(b"done\r\nb NOOP\r\n");
        assert_eq!(decoder.next_event(), Some(Event::IdleDone));
        assert!(matches!(decoder.next_event(), Some(Event::Command(_))));

        decoder.expect_idle_done();
        decoder.push(b"c NOOP\r\n");
        assert_eq!(decoder.next_event(), Some(Event::IdleInvalid));
    }

    #[test]
    fn numset_handles_star_and_reversed_ranges() {
        let set = NumSet(vec![(Bound::Value(5), Bound::Star)]);
        assert!(set.contains(7, 7));
        assert!(!set.contains(4, 7));
        // `5:*` on a mailbox whose largest is 3 still means message 3.
        assert!(set.contains(3, 3));
    }

    fn list(input: &str) -> (String, Vec<String>, Option<crate::ListOptions>) {
        match command(input) {
            Command::List {
                reference,
                patterns,
                lsub: false,
                extended,
            } => (reference, patterns, extended),
            other => panic!("{input}: {other:?}"),
        }
    }

    fn options(edit: impl FnOnce(&mut crate::ListOptions)) -> Option<crate::ListOptions> {
        let mut options = crate::ListOptions::default();
        edit(&mut options);
        Some(options)
    }

    #[test]
    fn basic_list_stays_basic() {
        assert_eq!(
            list("a LIST \"\" \"*\"\r\n"),
            ("".into(), vec!["*".into()], None)
        );
        assert_eq!(
            list("a LIST \"\" %\r\n"),
            ("".into(), vec!["%".into()], None)
        );
    }

    #[test]
    fn decodes_extended_list_selection_options() {
        assert_eq!(
            list("a LIST () \"\" \"*\"\r\n"),
            ("".into(), vec!["*".into()], options(|_| {}))
        );
        assert_eq!(
            list("a LIST (SPECIAL-USE) \"\" \"*\"\r\n").2,
            options(|o| o.special_use = true)
        );
        assert_eq!(
            list("a LIST (subscribed) \"\" \"*\"\r\n").2,
            options(|o| o.subscribed = true)
        );
        assert_eq!(
            list("a LIST (SUBSCRIBED RECURSIVEMATCH) \"\" \"*\"\r\n").2,
            options(|o| {
                o.subscribed = true;
                o.recursive_match = true;
            })
        );
        assert_eq!(
            list("a LIST (REMOTE SUBSCRIBED REMOTE) \"\" \"*\"\r\n").2,
            options(|o| {
                o.subscribed = true;
                o.remote = true;
            })
        );
        assert_eq!(
            list("a LIST (SUBSCRIBED SPECIAL-USE) \"\" \"*\"\r\n").2,
            options(|o| {
                o.subscribed = true;
                o.special_use = true;
            })
        );
    }

    #[test]
    fn decodes_extended_list_return_options() {
        assert_eq!(
            list("a LIST \"\" \"*\" RETURN (SPECIAL-USE)\r\n").2,
            options(|o| o.return_special_use = true)
        );
        assert_eq!(
            list("a LIST \"\" \"*\" RETURN (SUBSCRIBED CHILDREN SPECIAL-USE)\r\n").2,
            options(|o| {
                o.return_subscribed = true;
                o.return_children = true;
                o.return_special_use = true;
            })
        );
        assert_eq!(
            list("a LIST (SPECIAL-USE) \"\" \"*\" RETURN (CHILDREN SUBSCRIBED)\r\n").2,
            options(|o| {
                o.special_use = true;
                o.return_children = true;
                o.return_subscribed = true;
            })
        );
        assert_eq!(list("a LIST \"\" % RETURN ()\r\n").2, options(|_| {}));
        assert_eq!(
            list("a LIST \"\" % RETURN (STATUS (MESSAGES unseen MESSAGES) CHILDREN)\r\n").2,
            options(|o| {
                o.return_children = true;
                o.return_status = Some(vec![StatusItem::Messages, StatusItem::Unseen]);
            })
        );
    }

    #[test]
    fn decodes_several_patterns() {
        assert_eq!(
            list("a LIST \"\" (\"INBOX\" \"*\")\r\n"),
            ("".into(), vec!["INBOX".into(), "*".into()], options(|_| {}))
        );
        assert_eq!(
            list("a LIST \"\" (% Sent/%)\r\n").1,
            vec!["%".to_owned(), "Sent/%".to_owned()]
        );
    }

    #[test]
    fn extended_list_reads_strings_like_basic_list() {
        // A literal reference and pattern, a quoted escape, any case of
        // INBOX, and a modified UTF-7 name.
        let got = list("a LIST () {5}\r\ninbox {4+}\r\nA\\B* RETURN (CHILDREN)\r\n");
        assert_eq!((got.0.as_str(), got.1[0].as_str()), ("INBOX", "A\\B*"));
        let got = list("a LIST () \"\" \"Entw&APw-rfe/\\\"x\\\\\"\r\n");
        assert_eq!(got.1, vec!["Entwürfe/\"x\\".to_owned()]);
    }

    #[test]
    fn refuses_what_rfc_5258_refuses() {
        for input in [
            // RECURSIVEMATCH needs SUBSCRIBED.
            "a1 LIST (RECURSIVEMATCH) \"\" \"*\"\r\n",
            "a1 LIST (REMOTE RECURSIVEMATCH) \"\" \"*\"\r\n",
            "a1 LIST (SPECIAL-USE RECURSIVEMATCH) \"\" \"*\"\r\n",
            // Options this server does not know.
            "a1 LIST (X-FOO) \"\" \"*\"\r\n",
            "a1 LIST \"\" \"*\" RETURN (X-FOO)\r\n",
            "a1 LIST \"\" \"*\" RETURN (STATUS (SIZE))\r\n",
            "a1 LIST \"\" \"*\" RETURN (STATUS ())\r\n",
            // Broken syntax.
            "a1 LIST (SUBSCRIBED \"\" \"*\"\r\n",
            "a1 LIST \"\" (\"*\"\r\n",
            "a1 LIST \"\" ()\r\n",
            "a1 LIST \"\" \"*\" RETURN\r\n",
            "a1 LIST \"\" \"*\" EXTRA (CHILDREN)\r\n",
            "a1 LIST  () \"\" \"*\"\r\n",
            "a1 LIST () \"\" \"*\" \r\n",
            // What imap-codec refuses in a basic LIST stays refused: an
            // 8-bit quoted string, and NUL in a literal.
            "a1 LIST \"\" \"Entw\u{fc}rfe\"\r\n",
            "a1 LIST () \"\" \"Entw\u{fc}rfe\"\r\n",
            "a1 LIST \"\" {1+}\r\n\0\r\n",
            "a1 LIST () \"\" {1+}\r\n\0\r\n",
        ] {
            assert_eq!(
                events(input.as_bytes()),
                vec![Event::Bad { tag: "a1".into() }],
                "{input}"
            );
        }
    }
}
