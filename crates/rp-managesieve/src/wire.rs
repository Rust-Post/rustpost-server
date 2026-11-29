//! The ManageSieve wire format (RFC 5804 §4): reading commands, with their
//! quoted strings and literals, and writing strings and responses.
//!
//! A command is one line, except that a line ending in a literal marker
//! (`{N+}`, or `{N}`, which we accept too without sending a continuation)
//! is followed by N octets and then the rest of the command. The decoder
//! keeps reading until the line that ends the command, so a command with a
//! syntax error is still consumed whole and the next one starts cleanly.

/// Longest line outside literals (docs/sieve.md section 2.5).
pub const MAX_LINE: usize = 8 * 1024;
/// Longest literal accepted. Above the largest script size an administrator
/// can allow (1 MiB), so a too-large script gets `QUOTA/MAXSIZE` rather
/// than a dropped connection.
pub const MAX_LITERAL: usize = 2 * 1024 * 1024;
/// A command with more arguments than any command has is refused.
const MAX_TOKENS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    /// A bare word: a command name, a number or `ACTIVE`.
    Atom(String),
    /// A quoted string or a literal, as octets.
    String(Vec<u8>),
}

impl Token {
    pub fn as_atom(&self) -> Option<&str> {
        match self {
            Token::Atom(atom) => Some(atom),
            Token::String(_) => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// A complete command, as tokens.
    Command(Vec<Token>),
    /// A complete command that does not tokenize.
    Malformed(&'static str),
    /// A line or literal over the limits: the connection must end.
    TooLarge,
}

#[derive(Default)]
pub struct Decoder {
    buf: Vec<u8>,
    /// Where scanning for the end of the current line resumes.
    scanned: usize,
    /// Tokens of the command read so far.
    tokens: Vec<Token>,
    /// Set when part of the command failed to tokenize.
    error: Option<&'static str>,
    /// Octets of a literal still to come.
    literal: Option<usize>,
    /// Set once the decoder gave up: nothing more is produced.
    dead: bool,
}

impl Decoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, bytes: &[u8]) {
        if !self.dead {
            self.buf.extend_from_slice(bytes);
        }
    }

    /// Forgets everything received, as after STARTTLS: bytes sent before
    /// the handshake must not be executed after it.
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// The next complete event, or `None` until more bytes arrive.
    pub fn next_event(&mut self) -> Option<Event> {
        if self.dead {
            return None;
        }
        loop {
            if let Some(n) = self.literal {
                if self.buf.len() < n {
                    return None;
                }
                let bytes: Vec<u8> = self.buf.drain(..n).collect();
                self.tokens.push(Token::String(bytes));
                self.literal = None;
                self.scanned = 0;
                continue;
            }
            let Some(end) = find_crlf(&self.buf, self.scanned) else {
                if self.buf.len() > MAX_LINE {
                    self.dead = true;
                    return Some(Event::TooLarge);
                }
                self.scanned = self.buf.len().saturating_sub(1);
                return None;
            };
            if end > MAX_LINE {
                self.dead = true;
                return Some(Event::TooLarge);
            }
            let line: Vec<u8> = self.buf.drain(..end + 2).take(end).collect();
            self.scanned = 0;
            match tokenize(&line, &mut self.tokens) {
                Ok(Some(n)) if n > MAX_LITERAL => {
                    self.dead = true;
                    return Some(Event::TooLarge);
                }
                Ok(Some(n)) => self.literal = Some(n),
                Ok(None) => {}
                Err(why) => {
                    self.error.get_or_insert(why);
                    // Still honour a literal at the end of the line, so its
                    // octets are not read as commands.
                    match trailing_literal(&line) {
                        Some(n) if n > MAX_LITERAL => {
                            self.dead = true;
                            return Some(Event::TooLarge);
                        }
                        Some(n) => self.literal = Some(n),
                        None => {}
                    }
                }
            }
            if self.tokens.len() > MAX_TOKENS {
                self.error.get_or_insert("too many arguments");
                self.tokens.clear();
            }
            if self.literal.is_none() {
                let tokens = std::mem::take(&mut self.tokens);
                return Some(match self.error.take() {
                    Some(why) => Event::Malformed(why),
                    None if tokens.is_empty() => Event::Malformed("empty command"),
                    None => Event::Command(tokens),
                });
            }
        }
    }
}

fn find_crlf(buf: &[u8], from: usize) -> Option<usize> {
    buf.get(from..)?
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|i| i + from)
}

/// `{N}` or `{N+}` at the very end of a line.
fn trailing_literal(line: &[u8]) -> Option<usize> {
    let inner = line.strip_suffix(b"}")?;
    let open = inner.iter().rposition(|&b| b == b'{')?;
    let digits = &inner[open + 1..];
    let digits = digits.strip_suffix(b"+").unwrap_or(digits);
    parse_number(digits)
}

fn parse_number(digits: &[u8]) -> Option<usize> {
    if digits.is_empty() || digits.len() > 10 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// Tokenizes one line into `tokens`; returns the length of a literal that
/// follows it, if the line ends with a literal marker.
fn tokenize(line: &[u8], tokens: &mut Vec<Token>) -> Result<Option<usize>, &'static str> {
    let mut i = 0;
    while i < line.len() {
        match line[i] {
            b' ' => i += 1,
            b'"' => {
                let mut value = Vec::new();
                i += 1;
                loop {
                    match line.get(i) {
                        None => return Err("unterminated quoted string"),
                        Some(b'"') => break,
                        Some(b'\\') => match line.get(i + 1) {
                            Some(&c @ (b'"' | b'\\')) => {
                                value.push(c);
                                i += 2;
                            }
                            _ => return Err("bad escape in a quoted string"),
                        },
                        Some(0) => return Err("NUL in a quoted string"),
                        Some(&c) => {
                            value.push(c);
                            i += 1;
                        }
                    }
                }
                i += 1;
                if !matches!(line.get(i), None | Some(b' ')) {
                    return Err("a quoted string must be followed by a space");
                }
                tokens.push(Token::String(value));
            }
            b'{' => {
                let close = line[i..]
                    .iter()
                    .position(|&b| b == b'}')
                    .map(|p| p + i)
                    .ok_or("bad literal")?;
                if close + 1 != line.len() {
                    return Err("a literal marker must end the line");
                }
                let digits = &line[i + 1..close];
                let digits = digits.strip_suffix(b"+").unwrap_or(digits);
                return parse_number(digits).map(Some).ok_or("bad literal length");
            }
            _ => {
                let start = i;
                while i < line.len() && !matches!(line[i], b' ' | b'"' | b'{' | b'}') {
                    if !line[i].is_ascii_graphic() {
                        return Err("unexpected character");
                    }
                    i += 1;
                }
                if i == start {
                    return Err("unexpected character");
                }
                let atom = String::from_utf8_lossy(&line[start..i]).into_owned();
                tokens.push(Token::Atom(atom));
            }
        }
    }
    Ok(None)
}

/// A string for a response: quoted when it can be, else a literal.
pub fn string(value: &str) -> String {
    let quotable = value.len() <= 1024 && !value.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0));
    if quotable {
        let mut out = String::with_capacity(value.len() + 2);
        out.push('"');
        for c in value.chars() {
            if c == '"' || c == '\\' {
                out.push('\\');
            }
            out.push(c);
        }
        out.push('"');
        out
    } else {
        literal(value)
    }
}

/// A server literal (`{N}` CRLF octets), without a line end after it.
pub fn literal(value: &str) -> String {
    format!("{{{}}}\r\n{value}", value.len())
}

/// A whole response line: `OK`, `NO` or `BYE`, an optional code and an
/// optional text, with the line end.
pub fn response(kind: &str, code: Option<&str>, text: Option<&str>) -> String {
    let mut out = kind.to_owned();
    if let Some(code) = code {
        out.push_str(" (");
        out.push_str(code);
        out.push(')');
    }
    if let Some(text) = text {
        out.push(' ');
        out.push_str(&string(text));
    }
    out.push_str("\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(input: &[u8]) -> Vec<Event> {
        let mut decoder = Decoder::new();
        decoder.push(input);
        std::iter::from_fn(|| decoder.next_event()).collect()
    }

    fn atom(s: &str) -> Token {
        Token::Atom(s.into())
    }

    fn st(s: &str) -> Token {
        Token::String(s.as_bytes().to_vec())
    }

    #[test]
    fn quoted_strings_and_atoms() {
        assert_eq!(
            events(b"HAVESPACE \"my \\\"script\\\\\" 1024\r\n"),
            vec![Event::Command(vec![
                atom("HAVESPACE"),
                st("my \"script\\"),
                atom("1024")
            ])]
        );
        assert_eq!(
            events(b"capability\r\n"),
            vec![Event::Command(vec![atom("capability")])]
        );
        assert_eq!(
            events("GETSCRIPT \"año\"\r\n".as_bytes()),
            vec![Event::Command(vec![atom("GETSCRIPT"), st("año")])]
        );
    }

    #[test]
    fn non_synchronizing_and_synchronizing_literals() {
        let script = "require \"fileinto\";\r\nkeep;\r\n";
        let input = format!("PUTSCRIPT \"a\" {{{}+}}\r\n{script}\r\n", script.len());
        assert_eq!(
            events(input.as_bytes()),
            vec![Event::Command(vec![atom("PUTSCRIPT"), st("a"), st(script)])]
        );
        let input = format!("CHECKSCRIPT {{{}}}\r\n{script}\r\n", script.len());
        assert_eq!(
            events(input.as_bytes()),
            vec![Event::Command(vec![atom("CHECKSCRIPT"), st(script)])]
        );
        // Two literals in one command, and arguments after a literal.
        assert_eq!(
            events(b"RENAMESCRIPT {1+}\r\na {1+}\r\nb\r\n"),
            vec![Event::Command(vec![atom("RENAMESCRIPT"), st("a"), st("b")])]
        );
        assert_eq!(
            events(b"HAVESPACE {3+}\r\nabc 99\r\n"),
            vec![Event::Command(vec![
                atom("HAVESPACE"),
                st("abc"),
                atom("99")
            ])]
        );
    }

    #[test]
    fn literal_content_is_never_read_as_commands() {
        let input = b"CHECKSCRIPT {14+}\r\nLOGOUT\r\nNOOP\r\n\r\nNOOP\r\n\r\n";
        assert_eq!(
            events(input),
            vec![
                Event::Command(vec![atom("CHECKSCRIPT"), st("LOGOUT\r\nNOOP\r\n")]),
                Event::Command(vec![atom("NOOP")]),
                Event::Malformed("empty command"),
            ]
        );
    }

    #[test]
    fn waits_for_split_input() {
        let mut decoder = Decoder::new();
        for chunk in [&b"PUTSCRIPT \"x\" {4"[..], b"+}\r", b"\nke", b"ep\r", b"\n"] {
            assert_eq!(decoder.next_event(), None);
            decoder.push(chunk);
        }
        assert_eq!(
            decoder.next_event(),
            Some(Event::Command(vec![atom("PUTSCRIPT"), st("x"), st("keep")]))
        );
        assert_eq!(decoder.next_event(), None);
    }

    #[test]
    fn pipelined_commands_come_out_in_order() {
        assert_eq!(
            events(b"NOOP\r\nLISTSCRIPTS\r\nLOGOUT\r\n"),
            vec![
                Event::Command(vec![atom("NOOP")]),
                Event::Command(vec![atom("LISTSCRIPTS")]),
                Event::Command(vec![atom("LOGOUT")]),
            ]
        );
    }

    #[test]
    fn bad_input_is_malformed_and_consumed() {
        assert_eq!(
            events(b"GETSCRIPT \"open\r\nNOOP\r\n"),
            vec![
                Event::Malformed("unterminated quoted string"),
                Event::Command(vec![atom("NOOP")])
            ]
        );
        assert_eq!(
            events(b"GETSCRIPT \"a\\n\"\r\n"),
            vec![Event::Malformed("bad escape in a quoted string")]
        );
        assert_eq!(
            events(b"PUTSCRIPT \"a\"x\r\n"),
            vec![Event::Malformed(
                "a quoted string must be followed by a space"
            )]
        );
        assert_eq!(
            events(b"PUTSCRIPT {x+}\r\n"),
            vec![Event::Malformed("bad literal length")]
        );
        assert_eq!(
            events(b"PUTSCRIPT {3+} x\r\n"),
            vec![Event::Malformed("a literal marker must end the line")]
        );
        // A malformed line that still ends with a literal: the literal is
        // skipped, not executed.
        assert_eq!(
            events(b"PUTSCRIPT \"a\\x\" {6+}\r\nLOGOUT\r\nNOOP\r\n"),
            vec![
                Event::Malformed("bad escape in a quoted string"),
                Event::Command(vec![atom("NOOP")])
            ]
        );
        assert_eq!(
            events(b"\x01\r\n"),
            vec![Event::Malformed("unexpected character")]
        );
    }

    #[test]
    fn limits_end_the_connection() {
        let long = vec![b'A'; MAX_LINE + 2];
        assert_eq!(events(&long), vec![Event::TooLarge]);
        let mut long_line = vec![b'A'; MAX_LINE + 1];
        long_line.extend_from_slice(b"\r\n");
        assert_eq!(events(&long_line), vec![Event::TooLarge]);
        let huge = format!("PUTSCRIPT \"a\" {{{}+}}\r\n", MAX_LITERAL + 1);
        assert_eq!(events(huge.as_bytes()), vec![Event::TooLarge]);
        let mut decoder = Decoder::new();
        decoder.push(huge.as_bytes());
        assert_eq!(decoder.next_event(), Some(Event::TooLarge));
        decoder.push(b"NOOP\r\n");
        assert_eq!(decoder.next_event(), None, "nothing after giving up");
    }

    #[test]
    fn reset_drops_pipelined_bytes() {
        let mut decoder = Decoder::new();
        decoder.push(b"STARTTLS\r\nAUTHENTICATE \"PLAIN\" \"x\"\r\n");
        assert_eq!(
            decoder.next_event(),
            Some(Event::Command(vec![atom("STARTTLS")]))
        );
        decoder.reset();
        assert_eq!(decoder.next_event(), None);
    }

    #[test]
    fn encodes_strings() {
        assert_eq!(string("plain"), "\"plain\"");
        assert_eq!(string("a \"b\" \\"), "\"a \\\"b\\\" \\\\\"");
        assert_eq!(string("two\r\nlines"), "{10}\r\ntwo\r\nlines");
        assert_eq!(
            response("NO", Some("NONEXISTENT"), Some("No such script")),
            "NO (NONEXISTENT) \"No such script\"\r\n"
        );
        assert_eq!(response("OK", None, None), "OK\r\n");
    }
}
