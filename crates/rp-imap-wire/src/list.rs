//! The extended LIST command (RFC 5258), with the SPECIAL-USE options of
//! RFC 6154 and the STATUS return option of RFC 5819. `imap-codec` reads
//! only the basic LIST of RFC 3501, so a LIST it cannot read comes here.
//!
//! ```abnf
//! list             = "LIST" [SP list-select-opts] SP mailbox SP mbox-or-pat
//!                    [SP list-return-opts]
//! list-select-opts = "(" [option *(SP option)] ")"
//! mbox-or-pat      = list-mailbox / "(" list-mailbox *(SP list-mailbox) ")"
//! list-return-opts = "RETURN" SP "(" [return-option *(SP return-option)] ")"
//! return-option    = "SUBSCRIBED" / "CHILDREN" / "SPECIAL-USE" /
//!                    "STATUS" SP "(" status-att *(SP status-att) ")"
//! ```

use crate::cursor::{Cursor, atom_char};
use crate::{Command, ListOptions, StatusItem};

/// Most patterns one LIST may carry. RFC 5258 sets no limit, but each one
/// is kept and matched against every name, and the command is read before
/// the session knows who the client is.
pub const MAX_PATTERNS: usize = 64;

/// Most bytes the patterns of one LIST may hold together, each counted with
/// the reference it is joined to: the session compiles every pattern into
/// masks whose size grows with it, so the total is bounded before any is
/// compiled.
pub const MAX_PATTERN_BYTES: usize = 16 * 1024;

/// Reads a whole extended LIST command: tag, name, arguments and the
/// final CRLF, with any literal inline. `None` if it is not a valid
/// extended LIST, including an option this server does not know, which
/// RFC 5258 section 3 answers with BAD. A basic LIST is `None` too: this
/// only runs once imap-codec has refused the message, and imap-codec
/// decides what a basic LIST may contain.
///
/// Strings follow RFC 3501, as imap-codec reads them for a basic LIST:
/// 7-bit quoted strings and literals without NUL. UTF-8 quoted strings
/// (RFC 9051 4.3) come for every command at once, not here first.
pub(crate) fn parse(message: &[u8]) -> Option<Command> {
    let mut input = Cursor::new(message);
    input.tag()?;
    input.sp()?;
    if !input.atom()?.eq_ignore_ascii_case("LIST") {
        return None;
    }
    input.sp()?;
    let mut extended = None;
    if input.peek()? == b'(' {
        extended = Some(input.selection()?);
        input.sp()?;
    }
    let reference = mailbox(input.astring()?)?;
    input.sp()?;
    let patterns = if input.peek()? == b'(' {
        input.expect(b'(')?;
        let mut patterns = vec![pattern(input.list_mailbox()?)?];
        while input.peek()? == b' ' {
            if patterns.len() == MAX_PATTERNS {
                return None;
            }
            input.sp()?;
            patterns.push(pattern(input.list_mailbox()?)?);
        }
        input.expect(b')')?;
        extended.get_or_insert_with(ListOptions::default);
        patterns
    } else {
        vec![pattern(input.list_mailbox()?)?]
    };
    if input.peek()? == b' ' {
        input.sp()?;
        if !input.atom()?.eq_ignore_ascii_case("RETURN") {
            return None;
        }
        input.sp()?;
        input.returns(extended.get_or_insert_with(ListOptions::default))?;
    }
    input.end()?;
    extended.as_ref()?;
    let compiled: usize = patterns.iter().map(|p| reference.len() + p.len()).sum();
    if compiled > MAX_PATTERN_BYTES {
        return None;
    }
    Some(Command::List {
        reference,
        patterns,
        lsub: false,
        extended,
    })
}

/// A mailbox name, as `decode` reads it: modified UTF-7 decoded, and any
/// case of INBOX as INBOX.
fn mailbox(bytes: Vec<u8>) -> Option<String> {
    let name = String::from_utf8(bytes).ok()?;
    if name.eq_ignore_ascii_case("INBOX") {
        return Some("INBOX".to_owned());
    }
    Some(crate::mutf7::decode(&name))
}

fn pattern(bytes: Vec<u8>) -> Option<String> {
    String::from_utf8(bytes)
        .ok()
        .map(|name| crate::mutf7::decode(&name))
}

impl Cursor<'_> {
    /// `list-mailbox`: list-chars (ATOM-CHARs, `%`, `*` and `]`), a
    /// quoted string or a literal.
    fn list_mailbox(&mut self) -> Option<Vec<u8>> {
        match self.peek()? {
            b'"' | b'{' => self.string(),
            _ => self
                .run(|b| atom_char(b) || matches!(b, b'%' | b'*' | b']'))
                .map(<[u8]>::to_vec),
        }
    }

    fn selection(&mut self) -> Option<ListOptions> {
        let mut options = ListOptions::default();
        self.options(|_, name| {
            match name {
                "SUBSCRIBED" => options.subscribed = true,
                "SPECIAL-USE" => options.special_use = true,
                "RECURSIVEMATCH" => options.recursive_match = true,
                "REMOTE" => options.remote = true,
                _ => return None,
            }
            Some(())
        })?;
        // RECURSIVEMATCH needs a base option, and SUBSCRIBED is the only
        // one: REMOTE and SPECIAL-USE are independent options.
        if options.recursive_match && !options.subscribed {
            return None;
        }
        Some(options)
    }

    fn returns(&mut self, options: &mut ListOptions) -> Option<()> {
        self.options(|input, name| {
            match name {
                "SUBSCRIBED" => options.return_subscribed = true,
                "CHILDREN" => options.return_children = true,
                "SPECIAL-USE" => options.return_special_use = true,
                "STATUS" => {
                    input.sp()?;
                    let items = options.return_status.get_or_insert_with(Vec::new);
                    input.status_items(items)?;
                }
                _ => return None,
            }
            Some(())
        })
    }

    /// `"(" status-att *(SP status-att) ")"`, adding each item once.
    fn status_items(&mut self, items: &mut Vec<StatusItem>) -> Option<()> {
        self.expect(b'(')?;
        loop {
            let item = match self.name()?.as_str() {
                "MESSAGES" => StatusItem::Messages,
                "RECENT" => StatusItem::Recent,
                "UIDNEXT" => StatusItem::UidNext,
                "UIDVALIDITY" => StatusItem::UidValidity,
                "UNSEEN" => StatusItem::Unseen,
                "HIGHESTMODSEQ" => StatusItem::HighestModSeq,
                "DELETED" => StatusItem::Deleted,
                "SIZE" => StatusItem::Size,
                _ => return None,
            };
            if !items.contains(&item) {
                items.push(item);
            }
            if self.peek()? == b')' {
                break;
            }
            self.sp()?;
        }
        self.expect(b')')
    }
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn a_basic_list_is_left_to_imap_codec() {
        // Valid, but basic: imap-codec decides about it, so a basic LIST
        // it refused stays refused whatever this grammar would accept.
        assert_eq!(parse(b"a LIST \"\" \"*\"\r\n"), None);
        assert_eq!(parse(b"a LIST \"\" {1}\r\n*\r\n"), None);
        assert!(parse(b"a LIST () \"\" \"*\"\r\n").is_some());
        assert!(parse(b"a LIST \"\" (\"*\")\r\n").is_some());
        assert!(parse(b"a LIST \"\" \"*\" RETURN ()\r\n").is_some());
    }

    #[test]
    fn patterns_are_limited() {
        let list = |n: usize| {
            let patterns = vec!["x"; n].join(" ");
            parse(format!("a LIST \"\" ({patterns})\r\n").as_bytes())
        };
        assert!(list(super::MAX_PATTERNS).is_some());
        assert_eq!(list(super::MAX_PATTERNS + 1), None);
        // Bytes, counted with the reference each pattern is joined to.
        let long = "x".repeat(super::MAX_PATTERN_BYTES / 2 - 1);
        let line = |reference: &str| format!("a LIST {reference} ({long} {long})\r\n");
        assert!(parse(line("\"\"").as_bytes()).is_some());
        assert_eq!(parse(line("ab").as_bytes()), None);
    }
}
