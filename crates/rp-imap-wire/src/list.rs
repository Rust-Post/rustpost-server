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
/// Strings are read as imap-codec reads them for a basic LIST: quoted
/// strings of 7-bit text or UTF-8 (RFC 9051 4.3.1 has servers accept
/// UTF-8 in quoted strings in either revision), and literals without NUL.
/// Names are read in the client's mode (`utf8`: IMAP4rev2) by the same
/// `decode::names_in_mode` as the commands imap-codec reads.
pub(crate) fn parse(message: &[u8], utf8: bool) -> Option<Command> {
    let mut input = Cursor {
        bytes: message,
        at: 0,
    };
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
    input.expect(b'\r')?;
    input.expect(b'\n')?;
    if input.at != message.len() || extended.is_none() {
        return None;
    }
    let command = crate::decode::names_in_mode(
        Command::List {
            reference,
            patterns,
            lsub: false,
            extended,
        },
        utf8,
    );
    // Counted as the session compiles them: after the names are read in
    // the client's mode, which for modified UTF-7 can make them longer.
    let Command::List {
        reference,
        patterns,
        ..
    } = &command
    else {
        return None;
    };
    let compiled: usize = patterns.iter().map(|p| reference.len() + p.len()).sum();
    if compiled > MAX_PATTERN_BYTES {
        return None;
    }
    Some(command)
}

/// A mailbox name, as `decode` reads one before its mode applies: UTF-8,
/// and any case of INBOX as INBOX.
fn mailbox(bytes: Vec<u8>) -> Option<String> {
    let name = String::from_utf8(bytes).ok()?;
    if name.eq_ignore_ascii_case("INBOX") {
        return Some("INBOX".to_owned());
    }
    Some(name)
}

fn pattern(bytes: Vec<u8>) -> Option<String> {
    String::from_utf8(bytes).ok()
}

/// `ATOM-CHAR`: any CHAR but the atom-specials of RFC 3501.
fn atom_char(byte: u8) -> bool {
    byte.is_ascii()
        && !byte.is_ascii_control()
        && !matches!(
            byte,
            b'(' | b')' | b'{' | b' ' | b'%' | b'*' | b'"' | b'\\' | b']'
        )
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn expect(&mut self, byte: u8) -> Option<()> {
        (self.peek()? == byte).then(|| self.at += 1)
    }

    fn sp(&mut self) -> Option<()> {
        self.expect(b' ')
    }

    /// Takes the longest run of bytes that pass `keep`, if not empty.
    fn run(&mut self, keep: impl Fn(u8) -> bool) -> Option<&[u8]> {
        let start = self.at;
        while self.peek().is_some_and(&keep) {
            self.at += 1;
        }
        (self.at > start).then(|| &self.bytes[start..self.at])
    }

    /// `tag`: ASTRING-CHARs other than `+`.
    fn tag(&mut self) -> Option<()> {
        self.run(|b| (atom_char(b) || b == b']') && b != b'+')
            .map(|_| ())
    }

    fn atom(&mut self) -> Option<&str> {
        // ATOM-CHARs are ASCII, so this cannot fail.
        std::str::from_utf8(self.run(atom_char)?).ok()
    }

    /// `astring`: ASTRING-CHARs, a quoted string or a literal.
    fn astring(&mut self) -> Option<Vec<u8>> {
        match self.peek()? {
            b'"' | b'{' => self.string(),
            _ => self.run(|b| atom_char(b) || b == b']').map(<[u8]>::to_vec),
        }
    }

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

    fn string(&mut self) -> Option<Vec<u8>> {
        if self.peek()? == b'{' {
            return self.literal();
        }
        self.expect(b'"')?;
        let mut out = Vec::new();
        loop {
            match self.peek()? {
                b'"' => {
                    self.at += 1;
                    // `uQUOTED-CHAR` (RFC 9051 9, RFC 9755 3): the 8-bit
                    // bytes must make whole UTF-8 characters.
                    std::str::from_utf8(&out).ok()?;
                    return Some(out);
                }
                b'\\' => {
                    self.at += 1;
                    let escaped = self.peek()?;
                    if !matches!(escaped, b'"' | b'\\') {
                        return None;
                    }
                    out.push(escaped);
                }
                // TEXT-CHAR, without NUL, CR and LF, or a byte of UTF-8.
                b'\r' | b'\n' | 0 => return None,
                byte => out.push(byte),
            }
            self.at += 1;
        }
    }

    /// `{n}` or `{n+}`, CRLF, then n bytes.
    fn literal(&mut self) -> Option<Vec<u8>> {
        self.expect(b'{')?;
        let digits = std::str::from_utf8(self.run(|b| b.is_ascii_digit())?).ok()?;
        let length: usize = digits.parse().ok()?;
        if self.peek()? == b'+' {
            self.at += 1;
        }
        self.expect(b'}')?;
        self.expect(b'\r')?;
        self.expect(b'\n')?;
        let end = self.at.checked_add(length)?;
        let bytes = self.bytes.get(self.at..end)?;
        // CHAR8 excludes NUL.
        if bytes.contains(&0) {
            return None;
        }
        self.at = end;
        Some(bytes.to_vec())
    }

    /// The parenthesized list of options, each an atom, calling `option`
    /// with each name uppercased; `option` reads any value that follows.
    fn options(&mut self, mut option: impl FnMut(&mut Self, &str) -> Option<()>) -> Option<()> {
        self.expect(b'(')?;
        if self.peek()? != b')' {
            loop {
                let name = self.atom()?.to_ascii_uppercase();
                option(self, &name)?;
                if self.peek()? == b')' {
                    break;
                }
                self.sp()?;
            }
        }
        self.expect(b')')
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
            let item = match self.atom()?.to_ascii_uppercase().as_str() {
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

    fn parse_rev1(message: &[u8]) -> Option<crate::Command> {
        parse(message, false)
    }

    #[test]
    fn a_basic_list_is_left_to_imap_codec() {
        // Valid, but basic: imap-codec decides about it, so a basic LIST
        // it refused stays refused whatever this grammar would accept.
        assert_eq!(parse_rev1(b"a LIST \"\" \"*\"\r\n"), None);
        assert_eq!(parse_rev1(b"a LIST \"\" {1}\r\n*\r\n"), None);
        assert!(parse_rev1(b"a LIST () \"\" \"*\"\r\n").is_some());
        assert!(parse_rev1(b"a LIST \"\" (\"*\")\r\n").is_some());
        assert!(parse_rev1(b"a LIST \"\" \"*\" RETURN ()\r\n").is_some());
    }

    #[test]
    fn patterns_are_limited() {
        let list = |n: usize| {
            let patterns = vec!["x"; n].join(" ");
            parse_rev1(format!("a LIST \"\" ({patterns})\r\n").as_bytes())
        };
        assert!(list(super::MAX_PATTERNS).is_some());
        assert_eq!(list(super::MAX_PATTERNS + 1), None);
        // Bytes, counted with the reference each pattern is joined to.
        let long = "x".repeat(super::MAX_PATTERN_BYTES / 2 - 1);
        let line = |reference: &str| format!("a LIST {reference} ({long} {long})\r\n");
        assert!(parse_rev1(line("\"\"").as_bytes()).is_some());
        assert_eq!(parse_rev1(line("ab").as_bytes()), None);
        // Counted once the names are read in the client's mode: modified
        // UTF-7 for CJK takes fewer octets than the UTF-8 it stands for.
        let cjk = "\u{65e5}".repeat(2900);
        let encoded = crate::mutf7::encode(&cjk);
        assert!(2 * encoded.len() <= super::MAX_PATTERN_BYTES);
        assert!(2 * cjk.len() > super::MAX_PATTERN_BYTES);
        let line = format!("a LIST \"\" ({encoded} {encoded})\r\n");
        assert_eq!(parse(line.as_bytes(), false), None);
        assert!(parse(line.as_bytes(), true).is_some());
    }
}
