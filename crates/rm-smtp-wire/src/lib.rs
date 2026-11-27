//! SMTP wire format. `smtp-proto` is pinned and wrapped here; DATA framing is
//! ours because line-ending strictness is the defence against SMTP smuggling.
//! The client side (replies, dot-stuffing) is ours too: it is small, and the
//! outbound engine must never emit a line ending a receiver could misread.

use smtp_proto::{AUTH_LOGIN, AUTH_PLAIN, Error, Request};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Ehlo(String),
    Helo(String),
    Mail {
        from: String,
        size: usize,
    },
    Rcpt {
        to: String,
    },
    Data,
    Rset,
    Noop,
    Quit,
    StartTls,
    Auth {
        mechanism: AuthMechanism,
        /// The initial response, still base64-encoded. `Some("=")` is an
        /// explicitly empty one (RFC 4954, section 4).
        initial: Option<String>,
    },
    /// Parsed, but not offered by this server.
    NotImplemented(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthMechanism {
    Plain,
    Login,
    /// Any mechanism we do not implement.
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseError {
    Unknown,
    Syntax(String),
}

pub fn parse_command(line: &[u8]) -> Result<Command, ParseError> {
    let request = Request::parse(&mut line.iter()).map_err(|error| match error {
        Error::UnknownCommand => ParseError::Unknown,
        other => ParseError::Syntax(format!("{other:?}")),
    })?;
    Ok(match request {
        Request::Ehlo { host } => Command::Ehlo(host.into_owned()),
        Request::Helo { host } => Command::Helo(host.into_owned()),
        Request::Mail { from } => Command::Mail {
            size: from.size,
            from: from.address.into_owned(),
        },
        Request::Rcpt { to } => Command::Rcpt {
            to: to.address.into_owned(),
        },
        Request::Data => Command::Data,
        Request::Rset => Command::Rset,
        Request::Noop { .. } => Command::Noop,
        Request::Quit => Command::Quit,
        Request::StartTls => Command::StartTls,
        Request::Auth {
            mechanism,
            initial_response,
        } => Command::Auth {
            mechanism: match mechanism {
                AUTH_PLAIN => AuthMechanism::Plain,
                AUTH_LOGIN => AuthMechanism::Login,
                _ => AuthMechanism::Other,
            },
            initial: Some(initial_response.into_owned()).filter(|r| !r.is_empty()),
        },
        other => Command::NotImplemented(other.name()),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataEvent {
    NeedMore,
    /// The message ended; `consumed` bytes of the input belonged to it.
    Complete {
        consumed: usize,
        too_large: bool,
    },
    /// A CR or LF appeared without its partner. The receiver must stop: other
    /// servers disagree on where such a message ends.
    BareLineEnding,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    LineStart,
    Dot,
    DotCr,
    Text,
    Cr,
}

/// Incremental decoder for the DATA phase.
pub struct DataDecoder {
    state: State,
    out: Vec<u8>,
    limit: usize,
    too_large: bool,
}

impl DataDecoder {
    pub fn new(limit: usize) -> Self {
        Self {
            state: State::LineStart,
            out: Vec::new(),
            limit,
            too_large: false,
        }
    }

    fn emit(&mut self, bytes: &[u8]) {
        if self.out.len() + bytes.len() > self.limit {
            self.too_large = true;
            self.out = Vec::new();
        } else if !self.too_large {
            self.out.extend_from_slice(bytes);
        }
    }

    pub fn push(&mut self, input: &[u8]) -> DataEvent {
        for (i, &byte) in input.iter().enumerate() {
            self.state = match (self.state, byte) {
                (State::LineStart | State::Text, b'\n') | (State::Dot, b'\n') => {
                    return DataEvent::BareLineEnding;
                }
                (State::LineStart | State::Text, b'\r') => State::Cr,
                (State::LineStart, b'.') => State::Dot,
                (State::Dot, b'\r') => State::DotCr,
                (State::DotCr, b'\n') => {
                    return DataEvent::Complete {
                        consumed: i + 1,
                        too_large: self.too_large,
                    };
                }
                (State::DotCr | State::Cr, b) if b != b'\n' => {
                    return DataEvent::BareLineEnding;
                }
                (State::Cr, _) => {
                    self.emit(b"\r\n");
                    State::LineStart
                }
                (_, b) => {
                    self.emit(&[b]);
                    State::Text
                }
            };
        }
        DataEvent::NeedMore
    }

    pub fn into_message(self) -> Vec<u8> {
        self.out
    }
}

/// Encodes a message for the DATA phase: every line ends in CRLF (a bare CR
/// or LF becomes one), lines starting with a dot get another (RFC 5321,
/// section 4.5.2), and the result ends with the `.` terminator line.
pub fn dot_stuff(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len() + message.len() / 64 + 5);
    let mut line_start = true;
    let mut bytes = message.iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        match byte {
            b'\r' => {
                if bytes.peek() == Some(&b'\n') {
                    bytes.next();
                }
                out.extend_from_slice(b"\r\n");
                line_start = true;
            }
            b'\n' => {
                out.extend_from_slice(b"\r\n");
                line_start = true;
            }
            b => {
                if line_start && b == b'.' {
                    out.push(b'.');
                }
                out.push(b);
                line_start = false;
            }
        }
    }
    if !line_start {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    out
}

/// A complete SMTP reply, possibly spanning several lines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub code: u16,
    /// The text of each line, without the code and separator.
    pub lines: Vec<String>,
}

impl Reply {
    /// The enhanced status code (RFC 3463) at the start of the first line,
    /// if the server sent one that agrees with the basic code's class.
    pub fn enhanced(&self) -> Option<(u8, u16, u16)> {
        let first = self.lines.first()?;
        let token = first.split_ascii_whitespace().next()?;
        let mut parts = token.split('.');
        let class: u8 = parts.next()?.parse().ok()?;
        let subject: u16 = parts.next()?.parse().ok()?;
        let detail: u16 = parts.next()?.parse().ok()?;
        let agrees = u16::from(class) == self.code / 100;
        (parts.next().is_none() && agrees && matches!(class, 2 | 4 | 5))
            .then_some((class, subject, detail))
    }

    /// 2xx or 3xx.
    pub fn is_positive(&self) -> bool {
        (200..400).contains(&self.code)
    }

    /// One line, for logs, DSNs and the message trace. Control characters
    /// from the remote server are replaced.
    pub fn summary(&self) -> String {
        let text: String = self
            .lines
            .join(" ")
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(500)
            .collect();
        format!("{} {}", self.code, text.trim_end())
            .trim_end()
            .to_owned()
    }
}

/// Assembles replies from lines read off the connection.
#[derive(Default)]
pub struct ReplyParser {
    code: Option<u16>,
    lines: Vec<String>,
}

/// Longest reply a parser accepts, against servers that never stop.
const MAX_REPLY_LINES: usize = 128;

impl ReplyParser {
    /// Feeds one line (with or without its line ending). Returns the reply
    /// once its last line arrives.
    pub fn push(&mut self, line: &[u8]) -> Result<Option<Reply>, ParseError> {
        let line = line
            .strip_suffix(b"\n")
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
            .unwrap_or(line);
        let bad = || ParseError::Syntax("malformed reply".into());
        let digits = line.get(..3).ok_or_else(bad)?;
        if !digits.iter().all(u8::is_ascii_digit) || !(b'2'..=b'5').contains(&digits[0]) {
            return Err(bad());
        }
        let code = digits
            .iter()
            .fold(0u16, |acc, d| acc * 10 + u16::from(d - b'0'));
        if self.code.is_some_and(|c| c != code) {
            return Err(bad());
        }
        let (last, text) = match line.get(3) {
            None => (true, &[][..]),
            Some(b' ') => (true, &line[4..]),
            Some(b'-') => (false, &line[4..]),
            Some(_) => return Err(bad()),
        };
        self.code = Some(code);
        self.lines.push(String::from_utf8_lossy(text).into_owned());
        if last {
            let lines = std::mem::take(&mut self.lines);
            self.code = None;
            return Ok(Some(Reply { code, lines }));
        }
        if self.lines.len() > MAX_REPLY_LINES {
            return Err(bad());
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_auth() {
        assert_eq!(
            parse_command(b"AUTH PLAIN AGFuYQB4\r\n"),
            Ok(Command::Auth {
                mechanism: AuthMechanism::Plain,
                initial: Some("AGFuYQB4".into())
            })
        );
        assert_eq!(
            parse_command(b"AUTH LOGIN\r\n"),
            Ok(Command::Auth {
                mechanism: AuthMechanism::Login,
                initial: None
            })
        );
        assert!(matches!(
            parse_command(b"AUTH CRAM-MD5\r\n"),
            Ok(Command::Auth {
                mechanism: AuthMechanism::Other,
                ..
            })
        ));
    }

    #[test]
    fn dot_stuffing_escapes_leading_dots_and_terminates() {
        assert_eq!(dot_stuff(b"a\r\n.b\r\n..\r\n"), b"a\r\n..b\r\n...\r\n.\r\n");
        assert_eq!(dot_stuff(b".\r\n"), b"..\r\n.\r\n");
        assert_eq!(dot_stuff(b""), b".\r\n");
        // A missing final line ending is added, so the terminator stays alone.
        assert_eq!(dot_stuff(b"x"), b"x\r\n.\r\n");
        assert_eq!(dot_stuff(b"a.b\r\n"), b"a.b\r\n.\r\n");
    }

    #[test]
    fn dot_stuffing_never_emits_bare_line_endings() {
        let encoded = dot_stuff(b"a\n.\nb\rc\r\n");
        assert_eq!(encoded, b"a\r\n..\r\nb\r\nc\r\n.\r\n");
        // What we send must decode back to the normalized message.
        let mut decoder = DataDecoder::new(1024);
        assert_eq!(
            decoder.push(&encoded),
            DataEvent::Complete {
                consumed: encoded.len(),
                too_large: false
            }
        );
        assert_eq!(decoder.into_message(), b"a\r\n.\r\nb\r\nc\r\n");
    }

    #[test]
    fn parses_multiline_replies() {
        let mut parser = ReplyParser::default();
        assert_eq!(parser.push(b"250-mx.example.net\r\n"), Ok(None));
        assert_eq!(parser.push(b"250-PIPELINING\r\n"), Ok(None));
        let reply = parser.push(b"250 STARTTLS\r\n").unwrap().unwrap();
        assert_eq!(reply.code, 250);
        assert_eq!(reply.lines, ["mx.example.net", "PIPELINING", "STARTTLS"]);
        let reply = parser.push(b"550 5.1.1 no such user\r\n").unwrap().unwrap();
        assert_eq!(reply.enhanced(), Some((5, 1, 1)));
        assert_eq!(reply.summary(), "550 5.1.1 no such user");
        assert_eq!(parser.push(b"354\r\n").unwrap().unwrap().code, 354);
    }

    #[test]
    fn rejects_malformed_replies() {
        let mut parser = ReplyParser::default();
        assert!(parser.push(b"hello\r\n").is_err());
        assert!(parser.push(b"999 x\r\n").is_err());
        assert!(parser.push(b"250x\r\n").is_err());
        let mut parser = ReplyParser::default();
        parser.push(b"250-a\r\n").unwrap();
        assert!(parser.push(b"251 b\r\n").is_err());
    }

    #[test]
    fn enhanced_code_must_match_the_reply_class() {
        let contradictory = Reply {
            code: 450,
            lines: vec!["5.1.1 contradictory".into()],
        };
        assert_eq!(contradictory.enhanced(), None);
        let plain = Reply {
            code: 250,
            lines: vec!["OK".into()],
        };
        assert_eq!(plain.enhanced(), None);
    }

    fn decode(input: &[u8]) -> (DataEvent, Vec<u8>) {
        let mut decoder = DataDecoder::new(1024);
        let event = decoder.push(input);
        (event, decoder.into_message())
    }

    fn complete(consumed: usize) -> DataEvent {
        DataEvent::Complete {
            consumed,
            too_large: false,
        }
    }

    #[test]
    fn parses_core_commands() {
        assert_eq!(
            parse_command(b"EHLO mx.example.org\r\n"),
            Ok(Command::Ehlo("mx.example.org".into()))
        );
        assert_eq!(
            parse_command(b"MAIL FROM:<a@example.org> SIZE=120\r\n"),
            Ok(Command::Mail {
                from: "a@example.org".into(),
                size: 120
            })
        );
        assert_eq!(
            parse_command(b"RCPT TO:<b@example.org>\r\n"),
            Ok(Command::Rcpt {
                to: "b@example.org".into()
            })
        );
        assert_eq!(parse_command(b"BOGUS\r\n"), Err(ParseError::Unknown));
    }

    #[test]
    fn null_sender_is_accepted() {
        assert_eq!(
            parse_command(b"MAIL FROM:<>\r\n"),
            Ok(Command::Mail {
                from: String::new(),
                size: 0
            })
        );
    }

    #[test]
    fn ends_at_lone_dot_and_keeps_pipelined_bytes() {
        let input = b"hola\r\n.\r\nQUIT\r\n";
        let (event, message) = decode(input);
        assert_eq!(event, complete(9));
        assert_eq!(message, b"hola\r\n");
    }

    #[test]
    fn empty_message() {
        assert_eq!(decode(b".\r\n"), (complete(3), Vec::new()));
    }

    #[test]
    fn removes_dot_stuffing() {
        let (event, message) = decode(b"..hola\r\n...\r\n.\r\n");
        assert_eq!(event, complete(16));
        assert_eq!(message, b".hola\r\n..\r\n");
    }

    #[test]
    fn terminator_split_across_reads() {
        let mut decoder = DataDecoder::new(1024);
        for chunk in [&b"a\r"[..], b"\n", b".", b"\r"] {
            assert_eq!(decoder.push(chunk), DataEvent::NeedMore);
        }
        assert_eq!(decoder.push(b"\n"), complete(1));
        assert_eq!(decoder.into_message(), b"a\r\n");
    }

    #[test]
    fn rejects_smuggling_terminators() {
        for input in [
            &b"a\n.\n"[..],
            b"a\r\n.\nMAIL FROM",
            b"a\n.\r\n",
            b"a\r.\r\n",
            b"a\r\n.\r",
        ] {
            let mut decoder = DataDecoder::new(1024);
            let event = decoder.push(input);
            let event = if event == DataEvent::NeedMore {
                decoder.push(b"X")
            } else {
                event
            };
            assert_eq!(event, DataEvent::BareLineEnding, "{input:?}");
        }
    }

    #[test]
    fn oversize_message_is_flagged_and_drained() {
        let mut decoder = DataDecoder::new(4);
        assert_eq!(decoder.push(b"123456\r\n"), DataEvent::NeedMore);
        assert_eq!(
            decoder.push(b".\r\n"),
            DataEvent::Complete {
                consumed: 3,
                too_large: true
            }
        );
        assert!(decoder.into_message().is_empty());
    }
}
