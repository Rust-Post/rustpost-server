//! Tokens of RFC 5228 §8.1, with positions.
//!
//! Line ends are CRLF in stored scripts; a bare LF is accepted as a line
//! end too (CHECKSCRIPT may send one), and multi-line strings always come
//! out with CRLF.

use crate::diag::{Code, Diagnostic, Pos};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Tok {
    /// Lowercased.
    Ident(String),
    /// Lowercased, without the colon.
    Tag(String),
    Number(u64),
    /// Escapes resolved, multi-line strings dot-unstuffed.
    Str(String),
    LBracket,
    RBracket,
    LParen,
    RParen,
    LBrace,
    RBrace,
    Comma,
    Semicolon,
    Eof,
}

#[derive(Clone, Debug)]
pub(crate) struct Token {
    pub tok: Tok,
    pub pos: Pos,
}

pub(crate) struct Lexer<'a> {
    src: &'a str,
    at: usize,
    pos: Pos,
}

type LexResult<T> = Result<T, Diagnostic>;

impl<'a> Lexer<'a> {
    pub fn new(src: &'a str) -> Lexer<'a> {
        Lexer {
            src,
            at: 0,
            pos: Pos::START,
        }
    }

    fn peek(&self) -> Option<char> {
        self.src[self.at..].chars().next()
    }

    fn peek2(&self) -> Option<char> {
        let mut it = self.src[self.at..].chars();
        it.next();
        it.next()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.at += c.len_utf8();
        if c == '\n' {
            self.pos.line += 1;
            self.pos.column = 1;
        } else {
            self.pos.column += 1;
        }
        Some(c)
    }

    fn rest(&self) -> &'a str {
        &self.src[self.at..]
    }

    /// Skips whitespace and comments.
    fn skip_blank(&mut self) -> LexResult<()> {
        loop {
            match self.peek() {
                Some(' ' | '\t' | '\r' | '\n') => {
                    self.bump();
                }
                Some('#') => self.skip_hash_comment(),
                Some('/') if self.peek2() == Some('*') => {
                    let start = self.pos;
                    self.bump();
                    self.bump();
                    match self.rest().find("*/") {
                        Some(n) => {
                            let end = self.at + n + 2;
                            while self.at < end {
                                self.bump();
                            }
                        }
                        None => {
                            return Err(Diagnostic::new(
                                start,
                                Code::UnterminatedComment,
                                "comment is not closed with \"*/\"",
                            ));
                        }
                    }
                }
                _ => return Ok(()),
            }
        }
    }

    /// From `#` through the line end (or the end of the script).
    fn skip_hash_comment(&mut self) {
        while let Some(c) = self.bump() {
            if c == '\n' {
                break;
            }
        }
    }

    pub fn next_token(&mut self) -> LexResult<Token> {
        self.skip_blank()?;
        let pos = self.pos;
        let Some(c) = self.peek() else {
            return Ok(Token { tok: Tok::Eof, pos });
        };
        let tok = match c {
            '[' => self.single(Tok::LBracket),
            ']' => self.single(Tok::RBracket),
            '(' => self.single(Tok::LParen),
            ')' => self.single(Tok::RParen),
            '{' => self.single(Tok::LBrace),
            '}' => self.single(Tok::RBrace),
            ',' => self.single(Tok::Comma),
            ';' => self.single(Tok::Semicolon),
            '"' => Tok::Str(self.quoted(pos)?),
            ':' => {
                self.bump();
                match self.peek() {
                    Some(c) if c.is_ascii_alphabetic() || c == '_' => Tok::Tag(self.identifier()),
                    _ => return Err(Diagnostic::new(pos, Code::Syntax, "\":\" must start a tag")),
                }
            }
            '0'..='9' => Tok::Number(self.number(pos)?),
            c if c.is_ascii_alphabetic() || c == '_' => {
                let ident = self.identifier();
                if ident == "text" && self.peek() == Some(':') {
                    self.bump();
                    Tok::Str(self.multi_line(pos)?)
                } else {
                    Tok::Ident(ident)
                }
            }
            '\0' => {
                return Err(Diagnostic::new(
                    pos,
                    Code::Syntax,
                    "NUL characters are not allowed",
                ));
            }
            c => {
                return Err(Diagnostic::new(
                    pos,
                    Code::Syntax,
                    format!("unexpected character {}", describe_char(c)),
                ));
            }
        };
        Ok(Token { tok, pos })
    }

    fn single(&mut self, tok: Tok) -> Tok {
        self.bump();
        tok
    }

    fn identifier(&mut self) -> String {
        let mut s = String::new();
        while let Some(c) = self.peek() {
            if c.is_ascii_alphanumeric() || c == '_' {
                s.push(c.to_ascii_lowercase());
                self.bump();
            } else {
                break;
            }
        }
        s
    }

    fn number(&mut self, pos: Pos) -> LexResult<u64> {
        let mut value: u64 = 0;
        let too_large = || Diagnostic::new(pos, Code::Syntax, "number is too large");
        while let Some(c @ '0'..='9') = self.peek() {
            self.bump();
            value = value
                .checked_mul(10)
                .and_then(|v| v.checked_add(u64::from(c as u8 - b'0')))
                .ok_or_else(too_large)?;
        }
        let shift = match self.peek() {
            Some('k' | 'K') => 10,
            Some('m' | 'M') => 20,
            Some('g' | 'G') => 30,
            _ => 0,
        };
        if shift > 0 {
            self.bump();
            value = value.checked_mul(1 << shift).ok_or_else(too_large)?;
        }
        if matches!(self.peek(), Some(c) if c.is_ascii_alphanumeric() || c == '_') {
            return Err(Diagnostic::new(pos, Code::Syntax, "invalid number"));
        }
        Ok(value)
    }

    /// A quoted string; the opening quote is next.
    fn quoted(&mut self, start: Pos) -> LexResult<String> {
        self.bump();
        let mut s = String::new();
        loop {
            match self.bump() {
                None => {
                    return Err(Diagnostic::new(
                        start,
                        Code::UnterminatedString,
                        "string is not closed with a quote",
                    ));
                }
                Some('"') => return Ok(s),
                Some('\\') => match self.bump() {
                    // RFC 5228 §2.4.2: "\a" is just "a".
                    Some('\0') | None => {
                        return Err(Diagnostic::new(
                            start,
                            Code::UnterminatedString,
                            "string is not closed with a quote",
                        ));
                    }
                    Some(c) => s.push(c),
                },
                Some('\0') => {
                    return Err(Diagnostic::new(
                        start,
                        Code::Syntax,
                        "NUL characters are not allowed in strings",
                    ));
                }
                Some(c) => s.push(c),
            }
        }
    }

    /// The rest of a multi-line string after `text:` (RFC 5228 §2.4.2).
    fn multi_line(&mut self, start: Pos) -> LexResult<String> {
        while let Some(' ' | '\t') = self.peek() {
            self.bump();
        }
        match self.peek() {
            Some('#') => self.skip_hash_comment(),
            Some('\r') if self.peek2() == Some('\n') => {
                self.bump();
                self.bump();
            }
            Some('\n') => {
                self.bump();
            }
            None => {
                return Err(Diagnostic::new(
                    start,
                    Code::UnterminatedString,
                    "multi-line string is not closed with \".\"",
                ));
            }
            _ => {
                return Err(Diagnostic::new(
                    self.pos,
                    Code::Syntax,
                    "\"text:\" must be followed by a line end",
                ));
            }
        }
        let mut s = String::new();
        loop {
            if self.at >= self.src.len() {
                return Err(Diagnostic::new(
                    start,
                    Code::UnterminatedString,
                    "multi-line string is not closed with \".\"",
                ));
            }
            let rest = self.rest();
            let (line_len, end_len) = match rest.find('\n') {
                Some(n) if n > 0 && rest.as_bytes()[n - 1] == b'\r' => (n - 1, 2),
                Some(n) => (n, 1),
                None => (rest.len(), 0),
            };
            let line = &rest[..line_len];
            if line.contains('\0') {
                return Err(Diagnostic::new(
                    self.pos,
                    Code::Syntax,
                    "NUL characters are not allowed in strings",
                ));
            }
            let terminator = line == ".";
            if !terminator {
                s.push_str(
                    line.strip_prefix('.')
                        .filter(|l| l.starts_with('.'))
                        .unwrap_or(line),
                );
                s.push_str("\r\n");
            }
            let end = self.at + line_len + end_len;
            while self.at < end {
                self.bump();
            }
            if terminator {
                return Ok(s);
            }
            if end_len == 0 {
                return Err(Diagnostic::new(
                    start,
                    Code::UnterminatedString,
                    "multi-line string is not closed with \".\"",
                ));
            }
        }
    }
}

fn describe_char(c: char) -> String {
    if c.is_control() {
        format!("U+{:04X}", c as u32)
    } else {
        format!("\"{c}\"")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokens(src: &str) -> Result<Vec<Tok>, Diagnostic> {
        let mut lexer = Lexer::new(src);
        let mut out = Vec::new();
        loop {
            let t = lexer.next_token()?;
            if t.tok == Tok::Eof {
                return Ok(out);
            }
            out.push(t.tok);
        }
    }

    fn s(v: &str) -> Tok {
        Tok::Str(v.to_owned())
    }

    #[test]
    fn identifiers_tags_and_numbers_are_case_insensitive() {
        assert_eq!(
            tokens("IF Header :CONTAINS 100K 2m 3G 7").unwrap(),
            vec![
                Tok::Ident("if".into()),
                Tok::Ident("header".into()),
                Tok::Tag("contains".into()),
                Tok::Number(100 * 1024),
                Tok::Number(2 << 20),
                Tok::Number(3 << 30),
                Tok::Number(7),
            ]
        );
    }

    #[test]
    fn quoted_strings_resolve_escapes() {
        assert_eq!(tokens(r#""a\"b\\c\d""#).unwrap(), vec![s("a\"b\\cd")]);
        assert_eq!(tokens("\"two\r\nlines\"").unwrap(), vec![s("two\r\nlines")]);
        let err = tokens("\"open").unwrap_err();
        assert_eq!(
            (err.code, err.line, err.column),
            (Code::UnterminatedString, 1, 1)
        );
    }

    #[test]
    fn multi_line_strings_are_dot_unstuffed() {
        let src = "text: # comment\r\nline one\r\n..dotted\r\n.foo\r\n\r\n.\r\n;";
        assert_eq!(
            tokens(src).unwrap(),
            vec![s("line one\r\n.dotted\r\n.foo\r\n\r\n"), Tok::Semicolon]
        );
        // Bare LF line ends are accepted and come out as CRLF.
        assert_eq!(tokens("text:\nx\n.\n").unwrap(), vec![s("x\r\n")]);
        assert_eq!(tokens("text:\r\n.\r\n").unwrap(), vec![s("")]);
        let err = tokens("text:\r\nno end\r\n").unwrap_err();
        assert_eq!(err.code, Code::UnterminatedString);
        let err = tokens("text: x\r\n.\r\n").unwrap_err();
        assert_eq!(err.code, Code::Syntax);
    }

    #[test]
    fn comments_are_whitespace_and_do_not_nest() {
        assert_eq!(
            tokens("/* a /* b */ keep # c\r\n;").unwrap(),
            vec![Tok::Ident("keep".into()), Tok::Semicolon]
        );
        assert_eq!(tokens("/* a **/ x").unwrap(), vec![Tok::Ident("x".into())]);
        // The first "*/" ends the comment; the rest is not a comment.
        let err = tokens("/* a /* b */ c */").unwrap_err();
        assert_eq!(err.code, Code::Syntax);
        let err = tokens("keep;\r\n  /* open").unwrap_err();
        assert_eq!(
            (err.code, err.line, err.column),
            (Code::UnterminatedComment, 2, 3)
        );
    }

    #[test]
    fn positions_count_characters() {
        let mut lexer = Lexer::new("\"ñ\" x\r\n  y");
        assert_eq!(lexer.next_token().unwrap().pos, Pos { line: 1, column: 1 });
        assert_eq!(lexer.next_token().unwrap().pos, Pos { line: 1, column: 5 });
        assert_eq!(lexer.next_token().unwrap().pos, Pos { line: 2, column: 3 });
    }

    #[test]
    fn bad_numbers() {
        assert_eq!(
            tokens("99999999999999999999").unwrap_err().code,
            Code::Syntax
        );
        assert_eq!(tokens("10x").unwrap_err().code, Code::Syntax);
        assert_eq!(tokens("18014398509481984G").unwrap_err().code, Code::Syntax);
    }
}
