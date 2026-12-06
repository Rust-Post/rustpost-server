//! Client-to-server decoding, on top of `imap-codec`'s fragmentizer.

use crate::{
    Bound, Command, FetchItem, Flags, NumSet, QResync, SearchKey, Section, SectionKind, StatusItem,
    StoreKind, Tagged,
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
    /// A message exceeded the limit and cannot be read safely.
    TooLarge,
}

pub struct Decoder {
    fragmentizer: Fragmentizer,
    max_literal: u32,
    authenticating: bool,
    idling: bool,
}

impl Decoder {
    pub fn new(max_message: u32) -> Self {
        Self {
            fragmentizer: Fragmentizer::new(max_message),
            max_literal: max_message,
            authenticating: false,
            idling: false,
        }
    }

    /// The next line ends IDLE rather than being a command.
    pub fn expect_idle_done(&mut self) {
        self.idling = true;
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.fragmentizer.enqueue_bytes(bytes);
    }

    /// The next line is SASL data rather than a command.
    pub fn expect_auth_data(&mut self) {
        self.authenticating = true;
    }

    /// Returns the next event, or `None` if more bytes are needed.
    pub fn next_event(&mut self) -> Option<Event> {
        loop {
            let fragment = self.fragmentizer.progress()?;
            if let FragmentInfo::Line {
                announcement: Some(LiteralAnnouncement { mode, length }),
                ..
            } = fragment
            {
                if length > self.max_literal {
                    return Some(self.reject_literal());
                }
                if mode == LiteralMode::Sync {
                    return Some(Event::SendContinuation);
                }
                continue;
            }
            if self.fragmentizer.is_max_message_size_exceeded() {
                return Some(Event::TooLarge);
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

    fn reject_literal(&mut self) -> Event {
        match self.fragmentizer.decode_tag() {
            Some(tag) => {
                let tag = tag.as_ref().to_owned();
                self.fragmentizer.skip_message();
                Event::Bad { tag }
            }
            None => {
                self.fragmentizer.poison_message();
                Event::Malformed
            }
        }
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
                // imap-codec reads only the basic LIST; the extended one
                // (RFC 5258) is read here.
                match (tag, crate::list::parse(self.fragmentizer.message_bytes())) {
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

fn store_flags(values: &[Flag<'_>]) -> Flags {
    let mut result = Flags::default();
    for value in values {
        match value {
            Flag::Answered => result.sys |= flags::ANSWERED,
            Flag::Draft => result.sys |= flags::DRAFT,
            Flag::Flagged => result.sys |= flags::FLAGGED,
            Flag::Seen => result.sys |= flags::SEEN,
            Flag::Deleted => result.deleted = true,
            Flag::Keyword(atom) => {
                let keyword = atom.as_ref().to_ascii_lowercase();
                if !result.keywords.contains(&keyword) {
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
        WireKey::Larger(size) => SearchKey::Larger(*size),
        WireKey::Smaller(size) => SearchKey::Smaller(*size),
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

fn convert(body: CommandBody<'_>) -> Option<Command> {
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
            uids: Some(num_set(&sequence_set)),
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
                set: num_set(&sequence_set),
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
            set: num_set(&sequence_set),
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
            set: num_set(&sequence_set),
            mailbox: mailbox(&name)?,
            uid,
        },
        CommandBody::Move {
            sequence_set,
            mailbox: name,
            uid,
        } => Command::Move {
            set: num_set(&sequence_set),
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
mod tests {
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
        assert_eq!(set, NumSet(vec![(Bound::Value(1), Bound::Star)]));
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

    #[test]
    fn decodes_every_rfc3501_search_key() {
        let cases: Vec<(&str, SearchKey)> = vec![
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
        ];
        for (key, expected) in cases {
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
                set: NumSet(vec![(Bound::Value(1), Bound::Value(3))]),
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
