//! SMTP wire format. `smtp-proto` is pinned and wrapped here; DATA framing is
//! ours because line-ending strictness is the defence against SMTP smuggling.

use smtp_proto::{Error, Request};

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
    /// Parsed, but not offered by this server.
    NotImplemented(&'static str),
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

#[cfg(test)]
mod tests {
    use super::*;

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
