//! SEARCH with what `imap-codec` cannot read: result options (`RETURN`,
//! RFC 9051 6.4.4, from ESEARCH, RFC 4731), the saved result `$` (RFC
//! 5182) as a key or after `UID`, and `LARGER` and `SMALLER` past 32 bits
//! (RFC 9051's `number64`). Like the extended LIST, this runs only on a
//! message imap-codec refused, and gives a command only when it uses one
//! of those: imap-codec decides what a SEARCH without them may contain.
//!
//! ```abnf
//! search             = "SEARCH" [search-return-opts] SP search-program
//! search-return-opts = SP "RETURN" SP "(" [search-return-opt
//!                      *(SP search-return-opt)] ")"
//! search-return-opt  = "MIN" / "MAX" / "ALL" / "COUNT" / "SAVE"
//! search-program     = ["CHARSET" SP charset SP] search-key *(SP search-key)
//! search-key         =/ "LARGER" SP number64 / "SMALLER" SP number64
//! sequence-set       =/ "$"
//! ```
//!
//! Everything else follows imap-codec's grammar for SEARCH, so that a
//! SEARCH both read gives the same [`Command`] (see the differential tests
//! below): its keys, CONDSTORE's `MODSEQ`, its strings (quoted strings of
//! 7-bit text or UTF-8, and literals without NUL, as `cursor` reads them),
//! names in any case, and its nesting limit.
//!
//! The command is read before the session knows who the client is, so the
//! work and memory it may take are bounded: the parse is linear in the
//! message (it reads it once, and the first atom after SEARCH at most three
//! times), recursion is as deep as [`MAX_SEARCH_DEPTH`], and what it keeps
//! is bounded by [`MAX_RETURN_OPTIONS`], [`MAX_SEARCH_KEYS`],
//! [`MAX_SEARCH_RANGES`] and [`MAX_SEARCH_STRING_BYTES`]. A SEARCH past any of them is BAD.

use crate::cursor::Cursor;
use crate::{Bound, Command, NumSet, SearchKey, SearchReturn};

/// How deeply keys may nest, counting the outermost: parentheses, `NOT`
/// and `OR` each go one level down. The same as imap-codec's limit, so a
/// program is not refused or taken for its depth only when it has `$` or
/// `RETURN`.
pub const MAX_SEARCH_DEPTH: usize = 9;

/// Most result options one `RETURN (...)` may list. There are five, and a
/// repeat means nothing more, so a longer list is refused rather than read
/// to the end of the command.
pub const MAX_RETURN_OPTIONS: usize = 16;

/// Most keys one SEARCH may hold, at every depth. Every key is evaluated
/// for every message of the mailbox.
pub const MAX_SEARCH_KEYS: usize = 1024;

/// Most ranges the sequence sets of one SEARCH may hold together. Each one
/// takes 16 bytes kept from as little as 2 bytes read (`1,`).
pub const MAX_SEARCH_RANGES: usize = 64 * 1024;

/// Most bytes the strings of one SEARCH may hold together (search strings,
/// header names, keywords and the charset). Each one is matched against every message.
pub const MAX_SEARCH_STRING_BYTES: usize = 64 * 1024;

/// Reads a whole SEARCH or UID SEARCH: tag, name, arguments and the final
/// CRLF, with any literal inline. `None` if it is not valid, including a
/// result option this server does not know, which RFC 9051 6.4.4 answers
/// with BAD, or if it uses none of what this module is for.
pub(crate) fn parse(message: &[u8]) -> Option<Command> {
    let (command, extended) = read(message)?;
    extended.then_some(command)
}

/// The command, and whether it uses anything imap-codec cannot read.
pub(crate) fn read(message: &[u8]) -> Option<(Command, bool)> {
    let mut parser = Parser {
        input: Cursor::new(message),
        keys: 0,
        ranges: 0,
        strings: 0,
        extended: false,
    };
    let command = parser.search()?;
    Some((command, parser.extended))
}

const MONTHS: [&str; 12] = [
    "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
];

struct Parser<'a> {
    input: Cursor<'a>,
    /// Keys, ranges and string bytes read so far.
    keys: usize,
    ranges: usize,
    strings: usize,
    /// Whether anything imap-codec cannot read was used.
    extended: bool,
}

impl Parser<'_> {
    fn search(&mut self) -> Option<Command> {
        self.input.tag()?;
        self.input.sp()?;
        let mut name = self.input.atom()?;
        let uid = name.eq_ignore_ascii_case("UID");
        if uid {
            self.input.sp()?;
            name = self.input.atom()?;
        }
        if !name.eq_ignore_ascii_case("SEARCH") {
            return None;
        }
        self.input.sp()?;
        let mut ret = None;
        if self.word("RETURN") {
            self.input.sp()?;
            ret = Some(self.returns()?);
            self.input.sp()?;
            self.extended = true;
        }
        let mut charset = None;
        if self.word("CHARSET") {
            self.input.sp()?;
            charset = Some(self.charset()?);
            self.input.sp()?;
        }
        let mut keys = vec![self.key(1)?];
        while self.input.peek()? == b' ' {
            self.input.sp()?;
            keys.push(self.key(1)?);
        }
        self.input.end()?;
        Some(Command::Search {
            charset,
            keys,
            uid,
            ret,
        })
    }

    /// Takes the atom `word`, in any case, if it comes next.
    fn word(&mut self, word: &str) -> bool {
        let at = self.input.at;
        if self
            .input
            .atom()
            .is_some_and(|atom| atom.eq_ignore_ascii_case(word))
        {
            return true;
        }
        self.input.at = at;
        false
    }

    /// `"(" [search-return-opt *(SP search-return-opt)] ")"`. An empty
    /// list means ALL (RFC 9051 6.4.4).
    fn returns(&mut self) -> Option<SearchReturn> {
        let mut ret = SearchReturn::default();
        let mut options = 0;
        self.input.options(|_, name| {
            options += 1;
            if options > MAX_RETURN_OPTIONS {
                return None;
            }
            match name {
                "MIN" => ret.min = true,
                "MAX" => ret.max = true,
                "ALL" => ret.all = true,
                "COUNT" => ret.count = true,
                "SAVE" => ret.save = true,
                // RFC 9051 6.4.4: any other option MUST be refused with BAD.
                _ => return None,
            }
            Some(())
        })?;
        if ret == SearchReturn::default() {
            ret.all = true;
        }
        Some(ret)
    }

    /// `charset = atom / quoted`, counted with the strings.
    fn charset(&mut self) -> Option<String> {
        let charset = if self.input.peek()? == b'"' {
            // Quoted strings are UTF-8, so this cannot fail.
            String::from_utf8(self.input.quoted_within(self.strings_left())?).ok()?
        } else {
            let atom = self.input.atom()?;
            self.string_bytes(atom.len())?;
            return Some(atom.to_owned());
        };
        self.string_bytes(charset.len())?;
        Some(charset)
    }

    /// How many bytes of strings may still be kept.
    fn strings_left(&self) -> usize {
        MAX_SEARCH_STRING_BYTES.saturating_sub(self.strings)
    }

    /// Counts `n` bytes of strings against the limit.
    fn string_bytes(&mut self, n: usize) -> Option<()> {
        self.strings = self.strings.checked_add(n)?;
        (self.strings <= MAX_SEARCH_STRING_BYTES).then_some(())
    }

    /// A search string: an astring, which must be UTF-8 (the charsets this
    /// server accepts are US-ASCII and UTF-8), as `decode` reads one. One
    /// longer than the strings may still hold is refused before it is
    /// copied.
    fn text(&mut self) -> Option<String> {
        let bytes = self.input.astring_within(self.strings_left())?;
        self.string_bytes(bytes.len())?;
        String::from_utf8(bytes).ok()
    }

    /// `KEYWORD` and `UNKEYWORD`'s flag: an atom, lowercased.
    fn keyword(&mut self) -> Option<String> {
        let atom = self.input.atom()?;
        self.string_bytes(atom.len())?;
        Some(atom.to_ascii_lowercase())
    }

    fn key(&mut self, depth: usize) -> Option<SearchKey> {
        if depth > MAX_SEARCH_DEPTH {
            return None;
        }
        self.keys += 1;
        if self.keys > MAX_SEARCH_KEYS {
            return None;
        }
        match self.input.peek()? {
            b'(' => {
                self.input.expect(b'(')?;
                let mut keys = vec![self.key(depth + 1)?];
                while self.input.peek()? == b' ' {
                    self.input.sp()?;
                    keys.push(self.key(depth + 1)?);
                }
                self.input.expect(b')')?;
                return Some(SearchKey::And(keys));
            }
            b'$' => return self.saved(),
            b'0'..=b'9' | b'*' => return self.set().map(SearchKey::Seq),
            _ => {}
        }
        let key = match self.input.name()?.as_str() {
            "ALL" => SearchKey::All,
            "ANSWERED" => SearchKey::Answered,
            "DELETED" => SearchKey::Deleted,
            "DRAFT" => SearchKey::Draft,
            "FLAGGED" => SearchKey::Flagged,
            "SEEN" => SearchKey::Seen,
            "UNANSWERED" => SearchKey::Unanswered,
            "UNDELETED" => SearchKey::Undeleted,
            "UNDRAFT" => SearchKey::Undraft,
            "UNFLAGGED" => SearchKey::Unflagged,
            "UNSEEN" => SearchKey::Unseen,
            "NEW" => SearchKey::New,
            "OLD" => SearchKey::Old,
            "RECENT" => SearchKey::Recent,
            name => {
                self.input.sp()?;
                match name {
                    "BCC" => SearchKey::Bcc(self.text()?),
                    "BODY" => SearchKey::Body(self.text()?),
                    "CC" => SearchKey::Cc(self.text()?),
                    "FROM" => SearchKey::From(self.text()?),
                    "SUBJECT" => SearchKey::Subject(self.text()?),
                    "TEXT" => SearchKey::Text(self.text()?),
                    "TO" => SearchKey::To(self.text()?),
                    "HEADER" => {
                        let field = self.text()?;
                        self.input.sp()?;
                        SearchKey::Header(field, self.text()?)
                    }
                    "KEYWORD" => SearchKey::Keyword(self.keyword()?),
                    "UNKEYWORD" => SearchKey::Unkeyword(self.keyword()?),
                    "BEFORE" => SearchKey::Before(self.date()?),
                    "ON" => SearchKey::On(self.date()?),
                    "SINCE" => SearchKey::Since(self.date()?),
                    "SENTBEFORE" => SearchKey::SentBefore(self.date()?),
                    "SENTON" => SearchKey::SentOn(self.date()?),
                    "SENTSINCE" => SearchKey::SentSince(self.date()?),
                    "LARGER" => SearchKey::Larger(self.size()?),
                    "SMALLER" => SearchKey::Smaller(self.size()?),
                    "NOT" => SearchKey::Not(Box::new(self.key(depth + 1)?)),
                    "OR" => {
                        let a = self.key(depth + 1)?;
                        self.input.sp()?;
                        SearchKey::Or(Box::new(a), Box::new(self.key(depth + 1)?))
                    }
                    "UID" if self.input.peek()? == b'$' => self.saved()?,
                    "UID" => SearchKey::Uid(self.set()?),
                    "MODSEQ" => SearchKey::ModSeq(self.modseq()?),
                    _ => return None,
                }
            }
        };
        Some(key)
    }

    /// `$`, as a key or after `UID`.
    fn saved(&mut self) -> Option<SearchKey> {
        self.input.expect(b'$')?;
        self.extended = true;
        Some(SearchKey::Saved)
    }

    /// `sequence-set`: ranges and numbers, `*` among them, split by commas.
    fn set(&mut self) -> Option<NumSet> {
        let mut set = Vec::new();
        loop {
            let first = self.seq_number()?;
            let last = if self.input.peek() == Some(b':') {
                self.input.expect(b':')?;
                self.seq_number()?
            } else {
                first
            };
            self.ranges += 1;
            if self.ranges > MAX_SEARCH_RANGES {
                return None;
            }
            set.push((first, last));
            if self.input.peek() != Some(b',') {
                return Some(NumSet(set));
            }
            self.input.expect(b',')?;
        }
    }

    /// `seq-number = nz-number / "*"`, a non-zero 32-bit number, leading
    /// zeros allowed as imap-codec allows them.
    fn seq_number(&mut self) -> Option<Bound> {
        if self.input.peek()? == b'*' {
            self.input.expect(b'*')?;
            return Some(Bound::Star);
        }
        let value: u32 = self.input.digits()?.parse().ok()?;
        (value != 0).then_some(Bound::Value(value))
    }

    /// `number64`: at most 2^63 - 1 (RFC 9051 9). Past 32 bits, the
    /// command is one imap-codec cannot read.
    fn size(&mut self) -> Option<u64> {
        let value: u64 = self.input.digits()?.parse().ok()?;
        if value > i64::MAX as u64 {
            return None;
        }
        if value > u64::from(u32::MAX) {
            self.extended = true;
        }
        Some(value)
    }

    /// `search-modsequence` (RFC 7162 3.1.5) after `MODSEQ SP`:
    /// `[entry-name SP entry-type-req SP] mod-sequence-valzer`. The entry
    /// is checked and dropped, as `decode` drops it; the value is any
    /// 64-bit number, as imap-codec reads it.
    fn modseq(&mut self) -> Option<u64> {
        if self.input.peek()? == b'"' {
            // entry-flag-name = DQUOTE "/flags/" attr-flag DQUOTE, where
            // attr-flag is an atom, after `\\` for a system flag.
            self.input.expect(b'"')?;
            let prefix = self.input.bytes.get(self.input.at..)?.get(..7)?;
            if !prefix.eq_ignore_ascii_case(b"/flags/") {
                return None;
            }
            self.input.at += 7;
            if self.input.bytes.get(self.input.at..)?.starts_with(b"\\\\") {
                self.input.at += 2;
            }
            self.input.atom()?;
            self.input.expect(b'"')?;
            self.input.sp()?;
            let kind = self.input.atom()?;
            if !["priv", "shared", "all"]
                .iter()
                .any(|k| kind.eq_ignore_ascii_case(k))
            {
                return None;
            }
            self.input.sp()?;
        }
        self.input.digits()?.parse().ok()
    }

    /// `date = date-text / DQUOTE date-text DQUOTE`, where `date-text =
    /// date-day "-" date-month "-" date-year`, as days since 1970-01-01.
    /// A day that does not exist (30-Feb) is a syntax error, as for
    /// imap-codec.
    fn date(&mut self) -> Option<i64> {
        let quoted = self.input.peek()? == b'"';
        if quoted {
            self.input.expect(b'"')?;
        }
        let rest = self.input.bytes.get(self.input.at..)?;
        // date-day = 1*2DIGIT
        let digits = rest.iter().take(2).take_while(|b| b.is_ascii_digit());
        let day_len = digits.count();
        if day_len == 0 {
            return None;
        }
        let day: u8 = std::str::from_utf8(&rest[..day_len]).ok()?.parse().ok()?;
        self.input.at += day_len;
        self.input.expect(b'-')?;
        let month = self.input.bytes.get(self.input.at..)?.get(..3)?;
        let month = MONTHS
            .iter()
            .position(|name| month.eq_ignore_ascii_case(name.as_bytes()))?;
        self.input.at += 3;
        self.input.expect(b'-')?;
        // date-year = 4DIGIT
        let year = self.input.bytes.get(self.input.at..)?.get(..4)?;
        if !year.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let year: i32 = std::str::from_utf8(year).ok()?.parse().ok()?;
        self.input.at += 4;
        if quoted {
            self.input.expect(b'"')?;
        }
        let month = time::Month::try_from(u8::try_from(month + 1).ok()?).ok()?;
        let date = time::Date::from_calendar_date(year, month, day).ok()?;
        Some(i64::from(
            date.to_julian_day() - time::OffsetDateTime::UNIX_EPOCH.date().to_julian_day(),
        ))
    }
}

#[cfg(test)]
mod tests;
