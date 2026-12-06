//! A reader over one whole client message, for the commands this crate
//! parses itself because `imap-codec` cannot (`list`, `search`). The
//! message is what the fragmentizer framed: the command line, any literal
//! inline after its announcement, and the final CRLF.
//!
//! Strings follow RFC 3501, as imap-codec reads them: 7-bit quoted strings
//! and literals without NUL. UTF-8 quoted strings (RFC 9051 4.3) come for
//! every command at once, not here first.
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

    /// `1*DIGIT`, as text.
    pub(crate) fn digits(&mut self) -> Option<&'a str> {
        // Digits are ASCII, so this cannot fail.
        std::str::from_utf8(self.run(|b| b.is_ascii_digit())?).ok()
    }

    /// `astring`: ASTRING-CHARs, a quoted string or a literal.
    pub(crate) fn astring(&mut self) -> Option<Vec<u8>> {
        match self.peek()? {
            b'"' | b'{' => self.string(),
            _ => self.run(astring_char).map(<[u8]>::to_vec),
        }
    }

    /// `string`: a quoted string or a literal.
    pub(crate) fn string(&mut self) -> Option<Vec<u8>> {
        if self.peek()? == b'{' {
            return self.literal();
        }
        self.quoted()
    }

    /// `quoted`: TEXT-CHARs between double quotes, where `"` and `\` are
    /// escaped with `\`.
    pub(crate) fn quoted(&mut self) -> Option<Vec<u8>> {
        self.expect(b'"')?;
        let mut out = Vec::new();
        loop {
            match self.peek()? {
                b'"' => {
                    self.at += 1;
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
                // TEXT-CHAR: 7-bit, without NUL, CR and LF.
                b'\r' | b'\n' | 0 | 0x80.. => return None,
                byte => out.push(byte),
            }
            self.at += 1;
        }
    }

    /// `{n}` or `{n+}`, CRLF, then n bytes. `n` is a `number`, 32 bits at
    /// most, as for imap-codec and the fragmentizer that framed it.
    pub(crate) fn literal(&mut self) -> Option<Vec<u8>> {
        self.expect(b'{')?;
        let length: u32 = self.digits()?.parse().ok()?;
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
}
