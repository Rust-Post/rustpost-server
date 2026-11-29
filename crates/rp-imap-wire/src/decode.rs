//! Client-to-server decoding, on top of `imap-codec`'s fragmentizer.

use crate::{
    Bound, Command, FetchItem, Flags, NumSet, SearchKey, Section, SectionKind, StatusItem,
    StoreKind, Tagged,
};
use imap_codec::fragmentizer::{
    DecodeMessageError, FragmentInfo, Fragmentizer, LiteralAnnouncement,
};
use imap_codec::imap_types::auth::AuthenticateData;
use imap_codec::imap_types::command::CommandBody;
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
            | Err(DecodeMessageError::DecodingRemainder { .. })
            | Err(DecodeMessageError::MessageTooLong { .. })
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

fn search_key(key: &WireKey<'_>) -> SearchKey {
    match key {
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
        WireKey::Before(date) => day(date).map_or(SearchKey::Unsupported, SearchKey::Before),
        WireKey::On(date) => day(date).map_or(SearchKey::Unsupported, SearchKey::On),
        WireKey::Since(date) => day(date).map_or(SearchKey::Unsupported, SearchKey::Since),
        WireKey::New => SearchKey::New,
        WireKey::Old => SearchKey::Old,
        WireKey::Recent => SearchKey::Recent,
        WireKey::SequenceSet(set) => SearchKey::Seq(num_set(set)),
        WireKey::Uid(set) => SearchKey::Uid(num_set(set)),
        WireKey::And(keys) => SearchKey::And(keys.as_ref().iter().map(search_key).collect()),
        WireKey::Or(a, b) => SearchKey::Or(Box::new(search_key(a)), Box::new(search_key(b))),
        WireKey::Not(inner) => SearchKey::Not(Box::new(search_key(inner))),
        _ => SearchKey::Unsupported,
    }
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
        CommandBody::Select { mailbox: name, .. } => Command::Select {
            mailbox: mailbox(&name)?,
            read_only: false,
        },
        CommandBody::Examine { mailbox: name, .. } => Command::Select {
            mailbox: mailbox(&name)?,
            read_only: true,
        },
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
            pattern: pattern(&mailbox_wildcard)?,
            lsub: false,
        },
        CommandBody::Lsub {
            reference,
            mailbox_wildcard,
        } => Command::List {
            reference: mailbox(&reference)?,
            pattern: pattern(&mailbox_wildcard)?,
            lsub: true,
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
                LiteralOrLiteral8::Literal8(literal) => literal.data.to_vec(),
            },
        },
        CommandBody::Fetch {
            sequence_set,
            macro_or_item_names,
            uid,
        } => {
            let items = match &macro_or_item_names {
                MacroOrMessageDataItemNames::Macro(m) => {
                    m.expand().iter().filter_map(fetch_item).collect()
                }
                MacroOrMessageDataItemNames::MessageDataItemNames(items) => {
                    items.iter().filter_map(fetch_item).collect()
                }
            };
            Command::Fetch {
                set: num_set(&sequence_set),
                items,
                uid,
            }
        }
        CommandBody::Store {
            sequence_set,
            kind,
            response,
            flags,
            uid,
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
        },
        CommandBody::Search { criteria, uid, .. } => Command::Search {
            keys: criteria.as_ref().iter().map(search_key).collect(),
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
                read_only: false
            }
        );
    }

    #[test]
    fn decodes_uid_fetch_like_thunderbird() {
        let Command::Fetch { set, items, uid } = command(
            "a UID FETCH 1:* (UID RFC822.SIZE FLAGS BODY.PEEK[HEADER.FIELDS (From To)])\r\n",
        ) else {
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

        let Command::Search { keys, uid } = command("a UID SEARCH UNSEEN NOT DELETED\r\n") else {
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
}
