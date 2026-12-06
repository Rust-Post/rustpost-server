//! A reader over one whole client message, for the commands this crate
//! parses itself because `imap-codec` cannot (`list`, `search`). The
//! message is what the fragmentizer framed: the command line, any literal
//! inline after its announcement, and the final CRLF.
//!
//! Strings are read as imap-codec reads them with its `ext_utf8` feature:
//! quoted strings of 7-bit text or UTF-8 (RFC 9051 4.3.1 has servers accept
//! UTF-8 in quoted strings whatever the revision), and literals without
//! NUL.
//!
//! Each method either takes what it reads and returns it, or returns
//! `None`; a `None` ends the parse, so where the cursor stands after one
//! does not matter. Nothing here allocates more than what it returns, and
//! nothing looks at a byte more than once.

/// `ATOM-CHAR`: any CHAR but the atom-specials of RFC 3501.
pub(crate) fn atom_char(byte: u8) -> bool {
    byte.is_ascii()
        && !byte.is_ascii_control()
        && !matches!(
            byte,
            b'(' | b')' | b'{' | b' ' | b'%' | b'*' | b'"' | b'\\' | b']'
        )
}

/// `ASTRING-CHAR`: an ATOM-CHAR or `]`.
pub(crate) fn astring_char(byte: u8) -> bool {
    atom_char(byte) || byte == b']'
}

/// The longest name [`Cursor::name`] takes. The longest this crate knows
/// is `RECURSIVEMATCH` (14).
pub(crate) const MAX_NAME: usize = 32;

pub(crate) struct Cursor<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) at: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    pub(crate) fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    pub(crate) fn expect(&mut self, byte: u8) -> Option<()> {
        (self.peek()? == byte).then(|| self.at += 1)
    }

    pub(crate) fn sp(&mut self) -> Option<()> {
        self.expect(b' ')
    }

    /// The CRLF that ends the command, with nothing after it.
    pub(crate) fn end(&mut self) -> Option<()> {
        self.expect(b'\r')?;
        self.expect(b'\n')?;
        (self.at == self.bytes.len()).then_some(())
    }

    /// Takes the longest run of bytes that pass `keep`, if not empty.
    pub(crate) fn run(&mut self, keep: impl Fn(u8) -> bool) -> Option<&'a [u8]> {
        let start = self.at;
        while self.peek().is_some_and(&keep) {
            self.at += 1;
        }
        (self.at > start).then(|| &self.bytes[start..self.at])
    }

    /// `tag`: ASTRING-CHARs other than `+`.
    pub(crate) fn tag(&mut self) -> Option<&'a str> {
        // ASTRING-CHARs are ASCII, so this cannot fail.
        std::str::from_utf8(self.run(|b| astring_char(b) && b != b'+')?).ok()
    }

    pub(crate) fn atom(&mut self) -> Option<&'a str> {
        // ATOM-CHARs are ASCII, so this cannot fail.
        std::str::from_utf8(self.run(atom_char)?).ok()
    }

    /// An atom that names something (an option, a key, a status item),
    /// uppercased, if it is at most `MAX_NAME` bytes long: no name this
    /// crate knows is longer, and a longer atom is refused before it is
    /// copied.
    pub(crate) fn name(&mut self) -> Option<String> {
        let atom = self.atom()?;
        (atom.len() <= MAX_NAME).then(|| atom.to_ascii_uppercase())
    }

    /// `1*DIGIT`, as text.
    pub(crate) fn digits(&mut self) -> Option<&'a str> {
        // Digits are ASCII, so this cannot fail.
        std::str::from_utf8(self.run(|b| b.is_ascii_digit())?).ok()
    }

    /// `astring`: ASTRING-CHARs, a quoted string or a literal.
    pub(crate) fn astring(&mut self) -> Option<Vec<u8>> {
        self.astring_within(usize::MAX)
    }

    /// An `astring` of at most `max` bytes, refused before more is kept.
    pub(crate) fn astring_within(&mut self, max: usize) -> Option<Vec<u8>> {
        match self.peek()? {
            b'"' | b'{' => self.string_within(max),
            _ => {
                let atom = self.run(astring_char)?;
                (atom.len() <= max).then(|| atom.to_vec())
            }
        }
    }

    /// `string`: a quoted string or a literal.
    pub(crate) fn string(&mut self) -> Option<Vec<u8>> {
        self.string_within(usize::MAX)
    }

    fn string_within(&mut self, max: usize) -> Option<Vec<u8>> {
        if self.peek()? == b'{' {
            return self.literal_within(max);
        }
        self.quoted_within(max)
    }

    /// `quoted`, TEXT-CHARs or UTF-8 between double quotes where `"` and
    /// `\` are escaped with `\`, of at most `max` bytes once unescaped,
    /// refused before more is kept.
    pub(crate) fn quoted_within(&mut self, max: usize) -> Option<Vec<u8>> {
        self.expect(b'"')?;
        let mut out = Vec::new();
        loop {
            if out.len() > max {
                return None;
            }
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

    /// `{n}` or `{n+}`, CRLF, then n bytes. `n` is a `number`, 32 bits at
    /// most, as for imap-codec and the fragmentizer that framed it; and at
    /// most `max`, checked before anything is kept.
    fn literal_within(&mut self, max: usize) -> Option<Vec<u8>> {
        self.expect(b'{')?;
        let length: u32 = self.digits()?.parse().ok()?;
        if usize::try_from(length).ok()? > max {
            return None;
        }
        if self.peek()? == b'+' {
            self.at += 1;
        }
        self.expect(b'}')?;
        self.expect(b'\r')?;
        self.expect(b'\n')?;
        let end = self.at.checked_add(usize::try_from(length).ok()?)?;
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
    pub(crate) fn options(
        &mut self,
        mut option: impl FnMut(&mut Self, &str) -> Option<()>,
    ) -> Option<()> {
        self.expect(b'(')?;
        if self.peek()? != b')' {
            loop {
                let name = self.name()?;
                option(self, &name)?;
                if self.peek()? == b')' {
                    break;
                }
                self.sp()?;
            }
        }
        self.expect(b')')
    }
}

#[cfg(test)]
mod tests {
    use super::Cursor;

    /// A string longer than `max` is refused before it is copied, and so
    /// is a name longer than any this crate knows: a
    /// literal as announced, before its octets are looked at, and a quoted
    /// string one byte past `max`.
    #[test]
    fn a_string_past_its_bound_is_refused_before_it_is_kept() {
        let literal = [b"{100}\r\n".as_slice(), &[b'x'; 100]].concat();
        let mut input = Cursor::new(&literal);
        assert_eq!(input.astring_within(10), None);
        assert!(input.at <= 5, "{}", input.at);
        assert_eq!(
            Cursor::new(&literal).astring_within(100),
            Some(vec![b'x'; 100])
        );

        let quoted = format!("\"{}\"", "q".repeat(100));
        let mut input = Cursor::new(quoted.as_bytes());
        assert_eq!(input.astring_within(10), None);
        assert!(input.at <= 12, "{}", input.at);
        let escaped = b"\"a\\\\b\\\"c\"";
        assert_eq!(
            Cursor::new(escaped).astring_within(5),
            Some(b"a\\b\"c".to_vec())
        );
        assert_eq!(Cursor::new(escaped).astring_within(4), None);

        let atom = "a".repeat(100);
        assert_eq!(Cursor::new(atom.as_bytes()).name(), None);
        let longest = "a".repeat(super::MAX_NAME);
        assert_eq!(
            Cursor::new(longest.as_bytes()).name(),
            Some(longest.to_ascii_uppercase())
        );
        assert_eq!(Cursor::new(atom.as_bytes()).astring_within(99), None);
        assert_eq!(
            Cursor::new(atom.as_bytes()).astring_within(100),
            Some(atom.into_bytes())
        );
    }
}
