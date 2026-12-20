//! DEBUG lines for diagnosing clients: one per command received and one per
//! tagged status sent. Enabled with `RUST_LOG=info,rp_imap=debug`.
//!
//! What is never logged: LOGIN and AUTHENTICATE arguments (credentials),
//! SASL responses, APPEND literals and anything a FETCH returns. Only the
//! tagged status line of a response is looked at, never the data before
//! it. Client-supplied strings are written with `{:?}`, so a mailbox name
//! cannot forge a log line.

use rp_imap_wire::{Bound, Command, NumSet, SearchReturn, SeqSet, StoreKind};
use std::fmt::Write;

/// Longest argument summary written, in characters.
const MAX_SUMMARY: usize = 200;

const REDACTED: &str = "<redacted>";

fn bound(value: Bound) -> String {
    match value {
        Bound::Value(n) => n.to_string(),
        Bound::Star => "*".to_owned(),
    }
}

fn set(value: &NumSet) -> String {
    let parts: Vec<String> = value
        .0
        .iter()
        .map(|&(a, b)| {
            if a == b {
                bound(a)
            } else {
                format!("{}:{}", bound(a), bound(b))
            }
        })
        .collect();
    parts.join(",")
}

/// A set, or `$` for the saved search result.
fn seq_set(value: &SeqSet) -> String {
    match value {
        SeqSet::Set(value) => set(value),
        SeqSet::Saved => "$".to_owned(),
    }
}

/// SEARCH's result options, as RFC 9051 writes them.
fn returns(value: &SearchReturn) -> String {
    let options = [
        (value.min, "MIN"),
        (value.max, "MAX"),
        (value.all, "ALL"),
        (value.count, "COUNT"),
        (value.save, "SAVE"),
    ];
    let names: Vec<&str> = options
        .iter()
        .filter(|(on, _)| *on)
        .map(|&(_, name)| name)
        .collect();
    format!("RETURN ({})", names.join(" "))
}

fn uid_name(uid: bool, name: &'static str, uid_variant: &'static str) -> &'static str {
    if uid { uid_variant } else { name }
}

/// At most [`MAX_SUMMARY`] characters, with `...` when cut.
pub(crate) fn truncate(mut text: String) -> String {
    if let Some((cut, _)) = text.char_indices().nth(MAX_SUMMARY) {
        text.truncate(cut);
        text.push_str("...");
    }
    text
}

/// The command's name and a summary of its arguments, safe to log.
pub(crate) fn summary(command: &Command) -> (&'static str, String) {
    let (name, args) = match command {
        Command::Capability => ("CAPABILITY", String::new()),
        Command::Noop => ("NOOP", String::new()),
        Command::Logout => ("LOGOUT", String::new()),
        Command::StartTls => ("STARTTLS", String::new()),
        Command::Login { .. } => ("LOGIN", REDACTED.to_owned()),
        Command::Authenticate { .. } => ("AUTHENTICATE", REDACTED.to_owned()),
        Command::Select {
            mailbox,
            read_only,
            condstore,
            qresync,
        } => {
            let mut args = format!("{mailbox:?}");
            if *condstore {
                args.push_str(" (CONDSTORE)");
            }
            if let Some(q) = qresync {
                let _ = write!(args, " (QRESYNC {} {}", q.uidvalidity, q.modseq);
                if let Some(known) = &q.known_uids {
                    let _ = write!(args, " {}", set(known));
                }
                args.push(')');
            }
            (if *read_only { "EXAMINE" } else { "SELECT" }, args)
        }
        Command::Unselect => ("UNSELECT", String::new()),
        Command::Close => ("CLOSE", String::new()),
        Command::Check => ("CHECK", String::new()),
        Command::Expunge { uids: None } => ("EXPUNGE", String::new()),
        Command::Expunge { uids: Some(uids) } => ("UID EXPUNGE", seq_set(uids)),
        Command::List {
            reference,
            patterns,
            lsub,
            extended,
        } => (
            if *lsub { "LSUB" } else { "LIST" },
            match extended {
                None => format!("{reference:?} {:?}", patterns.join(" ")),
                Some(options) => format!("{reference:?} {patterns:?} {options:?}"),
            },
        ),
        Command::Status { mailbox, items } => ("STATUS", format!("{mailbox:?} {items:?}")),
        Command::Append {
            mailbox,
            flags,
            date,
            message,
        } => {
            let mut args = format!("{mailbox:?} {flags:?}");
            if let Some(date) = date {
                let _ = write!(args, " date={date}");
            }
            // The size only: the message itself is never logged.
            let _ = write!(args, " {{{} bytes}}", message.len());
            ("APPEND", args)
        }
        Command::Fetch {
            set: s,
            items,
            uid,
            changed_since,
            vanished,
        } => {
            let mut args = format!("{} {items:?}", seq_set(s));
            if let Some(since) = changed_since {
                let _ = write!(args, " CHANGEDSINCE {since}");
            }
            if *vanished {
                args.push_str(" VANISHED");
            }
            (uid_name(*uid, "FETCH", "UID FETCH"), args)
        }
        Command::Store {
            set: s,
            kind,
            flags,
            silent,
            uid,
            unchanged_since,
        } => {
            let kind = match kind {
                StoreKind::Add => "+FLAGS",
                StoreKind::Remove => "-FLAGS",
                StoreKind::Replace => "FLAGS",
            };
            let silent = if *silent { ".SILENT" } else { "" };
            let mut args = String::new();
            let _ = write!(args, "{}", seq_set(s));
            if let Some(since) = unchanged_since {
                let _ = write!(args, " (UNCHANGEDSINCE {since})");
            }
            let _ = write!(args, " {kind}{silent} {flags:?}");
            (uid_name(*uid, "STORE", "UID STORE"), args)
        }
        Command::Search {
            charset,
            keys,
            uid,
            ret,
        } => {
            let mut args = String::new();
            if let Some(ret) = ret {
                let _ = write!(args, "{} ", returns(ret));
            }
            if let Some(charset) = charset {
                let _ = write!(args, "CHARSET {charset:?} ");
            }
            let _ = write!(args, "{keys:?}");
            (uid_name(*uid, "SEARCH", "UID SEARCH"), args)
        }
        Command::Id => ("ID", String::new()),
        Command::Namespace => ("NAMESPACE", String::new()),
        Command::Subscribe { mailbox, subscribe } => (
            if *subscribe {
                "SUBSCRIBE"
            } else {
                "UNSUBSCRIBE"
            },
            format!("{mailbox:?}"),
        ),
        Command::Copy {
            set: s,
            mailbox,
            uid,
        } => (
            uid_name(*uid, "COPY", "UID COPY"),
            format!("{} {mailbox:?}", seq_set(s)),
        ),
        Command::Move {
            set: s,
            mailbox,
            uid,
        } => (
            uid_name(*uid, "MOVE", "UID MOVE"),
            format!("{} {mailbox:?}", seq_set(s)),
        ),
        Command::Create { mailbox } => ("CREATE", format!("{mailbox:?}")),
        Command::Delete { mailbox } => ("DELETE", format!("{mailbox:?}")),
        Command::Rename { from, to } => ("RENAME", format!("{from:?} {to:?}")),
        Command::Idle => ("IDLE", String::new()),
        Command::Enable { capabilities } => ("ENABLE", capabilities.join(" ")),
        Command::GetQuota { root } => ("GETQUOTA", format!("{root:?}")),
        Command::GetQuotaRoot { mailbox } => ("GETQUOTAROOT", format!("{mailbox:?}")),
        Command::SetQuota { root, limits } => ("SETQUOTA", format!("{root:?} {limits:?}")),
        Command::Unsupported => ("<unsupported>", String::new()),
    };
    (name, truncate(args))
}

/// A tagged status line: its tag, OK/NO/BAD, the response code (what is
/// between the brackets, if any) and the text.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Status<'a> {
    pub tag: &'a str,
    pub status: &'a str,
    pub code: &'a str,
    pub text: &'a str,
}

/// Reads the first line of what is about to be sent, if it is a tagged
/// status. Untagged data (`*`) and continuations (`+`) are not.
pub(crate) fn status(bytes: &[u8]) -> Option<Status<'_>> {
    // Checked first, so a FETCH carrying a large literal is not scanned.
    if matches!(bytes.first(), None | Some(b'*' | b'+')) {
        return None;
    }
    let end = bytes
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(bytes.len());
    let line = std::str::from_utf8(&bytes[..end]).ok()?;
    let (tag, rest) = line.split_once(' ')?;
    let (status, rest) = rest.split_once(' ').unwrap_or((rest, ""));
    if !matches!(status, "OK" | "NO" | "BAD") {
        return None;
    }
    let (code, text) = match rest.strip_prefix('[').and_then(|r| r.split_once(']')) {
        Some((code, text)) => (code, text.trim_start()),
        None => ("", rest),
    };
    Some(Status {
        tag,
        status,
        code,
        text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rp_imap_wire::{Flags, SearchKey};

    #[test]
    fn credentials_and_literals_are_never_in_a_summary() {
        let login = Command::Login {
            user: "ana@example.org".into(),
            password: "s3creta".into(),
        };
        assert_eq!(summary(&login), ("LOGIN", "<redacted>".to_owned()));
        let auth = Command::Authenticate {
            mechanism: "PLAIN".into(),
            initial: Some(b"\0ana\0s3creta".to_vec()),
        };
        assert_eq!(summary(&auth), ("AUTHENTICATE", "<redacted>".to_owned()));
        let append = Command::Append {
            mailbox: "Sent".into(),
            flags: Flags::default(),
            date: None,
            message: b"Subject: private\r\n\r\nsecret body".to_vec(),
        };
        let (name, args) = summary(&append);
        assert_eq!(name, "APPEND");
        // The messages do not print `args`: if the test fails, it is
        // because the summary holds message text, which a log must not.
        assert!(args.contains("{31 bytes}"), "the summary lacks the size");
        assert!(
            !args.contains("secret") && !args.contains("private"),
            "the summary holds message text"
        );
    }

    #[test]
    fn summaries_name_the_command_and_cut_long_arguments() {
        let search = Command::Search {
            charset: Some("UTF-8".into()),
            keys: vec![SearchKey::Since(20_786), SearchKey::Unseen],
            uid: true,
            ret: None,
        };
        assert_eq!(
            summary(&search),
            (
                "UID SEARCH",
                "CHARSET \"UTF-8\" [Since(20786), Unseen]".to_owned()
            )
        );
        let fetch = Command::Fetch {
            set: SeqSet::Set(NumSet(vec![
                (Bound::Value(1), Bound::Star),
                (Bound::Value(7), Bound::Value(7)),
            ])),
            items: vec![],
            uid: false,
            changed_since: None,
            vanished: false,
        };
        assert_eq!(summary(&fetch), ("FETCH", "1:*,7 []".to_owned()));
        // A hostile name stays on one line.
        let select = Command::Select {
            mailbox: "a\r\nb".into(),
            read_only: true,
            condstore: false,
            qresync: None,
        };
        assert_eq!(summary(&select), ("EXAMINE", "\"a\\r\\nb\"".to_owned()));
        let long = Command::Create {
            mailbox: "x".repeat(500),
        };
        let (_, args) = summary(&long);
        assert_eq!(args.chars().count(), MAX_SUMMARY + 3);
        assert!(args.ends_with("..."));
    }

    #[test]
    fn summaries_show_result_options_and_the_saved_result() {
        let search = Command::Search {
            charset: None,
            keys: vec![SearchKey::Saved, SearchKey::Larger(5_000_000_000)],
            uid: false,
            ret: Some(SearchReturn {
                min: true,
                save: true,
                ..SearchReturn::default()
            }),
        };
        assert_eq!(
            summary(&search),
            (
                "SEARCH",
                "RETURN (MIN SAVE) [Saved, Larger(5000000000)]".to_owned()
            )
        );
        let fetch = Command::Fetch {
            set: SeqSet::Saved,
            items: vec![],
            uid: true,
            changed_since: None,
            vanished: false,
        };
        assert_eq!(summary(&fetch), ("UID FETCH", "$ []".to_owned()));
        let store = Command::Store {
            set: SeqSet::Saved,
            kind: StoreKind::Add,
            flags: Flags::default(),
            silent: true,
            uid: false,
            unchanged_since: None,
        };
        assert!(summary(&store).1.starts_with("$ +FLAGS.SILENT"));
        let copy = Command::Copy {
            set: SeqSet::Saved,
            mailbox: "Junk".into(),
            uid: false,
        };
        assert_eq!(summary(&copy), ("COPY", "$ \"Junk\"".to_owned()));
        let moved = Command::Move {
            set: SeqSet::Saved,
            mailbox: "Junk".into(),
            uid: true,
        };
        assert_eq!(summary(&moved), ("UID MOVE", "$ \"Junk\"".to_owned()));
        let expunge = Command::Expunge {
            uids: Some(SeqSet::Saved),
        };
        assert_eq!(summary(&expunge), ("UID EXPUNGE", "$".to_owned()));
    }

    #[test]
    fn summaries_of_the_quota_commands() {
        let get = Command::GetQuota {
            root: "\"\r\n".into(),
        };
        assert_eq!(summary(&get), ("GETQUOTA", "\"\\\"\\r\\n\"".to_owned()));
        let root = Command::GetQuotaRoot {
            mailbox: "Año".into(),
        };
        assert_eq!(summary(&root), ("GETQUOTAROOT", "\"Año\"".to_owned()));
        let set = Command::SetQuota {
            root: String::new(),
            limits: vec![("STORAGE".into(), 512)],
        };
        assert_eq!(
            summary(&set),
            ("SETQUOTA", "\"\" [(\"STORAGE\", 512)]".to_owned())
        );
    }

    #[test]
    fn finds_tagged_statuses_only() {
        assert_eq!(
            status(b"a1 NO [BADCHARSET (US-ASCII UTF-8)] charset not supported\r\n"),
            Some(Status {
                tag: "a1",
                status: "NO",
                code: "BADCHARSET (US-ASCII UTF-8)",
                text: "charset not supported",
            })
        );
        assert_eq!(
            status(b"t2 OK SEARCH completed\r\n"),
            Some(Status {
                tag: "t2",
                status: "OK",
                code: "",
                text: "SEARCH completed",
            })
        );
        assert_eq!(status(b"* SEARCH 1 2\r\n"), None);
        assert_eq!(status(b"* 1 FETCH (BODY[] {5}\r\nt OK x)\r\n"), None);
        assert_eq!(status(b"+ idling\r\n"), None);
    }
}
