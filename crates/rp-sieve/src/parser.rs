//! The grammar of RFC 5228 §8.2, into an untyped tree that the checker
//! turns into commands. Syntax errors stop parsing; the depth and node
//! limits are enforced here so that no input can exhaust the stack.

use crate::diag::{Code, Diagnostic, Pos};
use crate::lexer::{Lexer, Tok, Token};

#[derive(Clone, Debug)]
pub(crate) struct RawString {
    pub value: String,
    pub pos: Pos,
}

#[derive(Clone, Debug)]
pub(crate) enum RawArg {
    Tag(String, Pos),
    Number(u64, Pos),
    /// `list` is true when written with brackets.
    Strings {
        items: Vec<RawString>,
        list: bool,
        pos: Pos,
    },
}

impl RawArg {
    pub fn pos(&self) -> Pos {
        match self {
            RawArg::Tag(_, pos) | RawArg::Number(_, pos) | RawArg::Strings { pos, .. } => *pos,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct RawTest {
    pub name: String,
    pub pos: Pos,
    pub args: Vec<RawArg>,
    pub tests: Vec<RawTest>,
    /// The tests were written as a parenthesised test list.
    pub test_list: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct RawCommand {
    pub name: String,
    pub pos: Pos,
    pub args: Vec<RawArg>,
    pub tests: Vec<RawTest>,
    pub test_list: bool,
    pub block: Option<Vec<RawCommand>>,
}

pub(crate) struct Parser<'a> {
    lexer: Lexer<'a>,
    token: Token,
    max_depth: u32,
    max_nodes: u32,
    nodes: u32,
}

type ParseResult<T> = Result<T, Diagnostic>;

pub(crate) fn parse(src: &str, max_depth: u32, max_nodes: u32) -> ParseResult<Vec<RawCommand>> {
    let mut lexer = Lexer::new(src);
    let token = lexer.next_token()?;
    let mut parser = Parser {
        lexer,
        token,
        max_depth,
        max_nodes,
        nodes: 0,
    };
    let commands = parser.commands(0)?;
    match parser.token.tok {
        Tok::Eof => Ok(commands),
        Tok::RBrace => Err(parser.error("\"}\" without a matching \"{\"")),
        _ => Err(parser.unexpected("a command")),
    }
}

impl Parser<'_> {
    fn advance(&mut self) -> ParseResult<Token> {
        let next = self.lexer.next_token()?;
        Ok(std::mem::replace(&mut self.token, next))
    }

    fn error(&self, message: impl Into<String>) -> Diagnostic {
        Diagnostic::new(self.token.pos, Code::Syntax, message)
    }

    fn unexpected(&self, wanted: &str) -> Diagnostic {
        self.error(format!(
            "expected {wanted}, found {}",
            describe(&self.token.tok)
        ))
    }

    fn count_node(&mut self, pos: Pos) -> ParseResult<()> {
        self.nodes += 1;
        if self.nodes > self.max_nodes {
            return Err(Diagnostic::new(
                pos,
                Code::TooManyNodes,
                format!(
                    "the script has more than {} commands and tests",
                    self.max_nodes
                ),
            ));
        }
        Ok(())
    }

    /// Commands until `}` or the end. `depth` is the number of enclosing
    /// blocks.
    fn commands(&mut self, depth: u32) -> ParseResult<Vec<RawCommand>> {
        let mut out = Vec::new();
        loop {
            match &self.token.tok {
                Tok::Ident(_) => out.push(self.command(depth)?),
                Tok::Eof | Tok::RBrace => return Ok(out),
                _ => return Err(self.unexpected("a command")),
            }
        }
    }

    fn command(&mut self, depth: u32) -> ParseResult<RawCommand> {
        let Token {
            tok: Tok::Ident(name),
            pos,
        } = self.advance()?
        else {
            unreachable!("command() is called on an identifier");
        };
        self.count_node(pos)?;
        let args = self.arguments()?;
        let (tests, test_list) = self.optional_tests(0)?;
        let block = match self.token.tok {
            Tok::Semicolon => {
                self.advance()?;
                None
            }
            Tok::LBrace => {
                let open = self.token.pos;
                if depth + 1 > self.max_depth {
                    return Err(Diagnostic::new(
                        open,
                        Code::TooDeep,
                        format!("blocks are nested more than {} deep", self.max_depth),
                    ));
                }
                self.advance()?;
                let body = self.commands(depth + 1)?;
                if self.token.tok != Tok::RBrace {
                    return Err(Diagnostic::new(
                        open,
                        Code::Syntax,
                        "block is not closed with \"}\"",
                    ));
                }
                self.advance()?;
                Some(body)
            }
            _ => {
                return Err(self.error(format!(
                    "expected \";\" or a block after \"{name}\", found {}",
                    describe(&self.token.tok)
                )));
            }
        };
        Ok(RawCommand {
            name,
            pos,
            args,
            tests,
            test_list,
            block,
        })
    }

    fn arguments(&mut self) -> ParseResult<Vec<RawArg>> {
        let mut args = Vec::new();
        loop {
            let pos = self.token.pos;
            match &self.token.tok {
                Tok::Tag(_) => {
                    let Tok::Tag(tag) = self.advance()?.tok else {
                        unreachable!()
                    };
                    args.push(RawArg::Tag(tag, pos));
                }
                Tok::Number(n) => {
                    let n = *n;
                    self.advance()?;
                    args.push(RawArg::Number(n, pos));
                }
                Tok::Str(_) => {
                    let Tok::Str(value) = self.advance()?.tok else {
                        unreachable!()
                    };
                    args.push(RawArg::Strings {
                        items: vec![RawString { value, pos }],
                        list: false,
                        pos,
                    });
                }
                Tok::LBracket => {
                    self.advance()?;
                    let mut items = Vec::new();
                    loop {
                        let item_pos = self.token.pos;
                        match self.advance()?.tok {
                            Tok::Str(value) => items.push(RawString {
                                value,
                                pos: item_pos,
                            }),
                            other => {
                                return Err(Diagnostic::new(
                                    item_pos,
                                    Code::Syntax,
                                    format!(
                                        "expected a string in the list, found {}",
                                        describe(&other)
                                    ),
                                ));
                            }
                        }
                        let sep_pos = self.token.pos;
                        match self.advance()?.tok {
                            Tok::Comma => continue,
                            Tok::RBracket => break,
                            other => {
                                return Err(Diagnostic::new(
                                    sep_pos,
                                    Code::Syntax,
                                    format!(
                                        "expected \",\" or \"]\" in the string list, found {}",
                                        describe(&other)
                                    ),
                                ));
                            }
                        }
                    }
                    args.push(RawArg::Strings {
                        items,
                        list: true,
                        pos,
                    });
                }
                _ => return Ok(args),
            }
        }
    }

    /// A test or a test list, if one follows. `depth` is the number of
    /// enclosing tests.
    fn optional_tests(&mut self, depth: u32) -> ParseResult<(Vec<RawTest>, bool)> {
        match self.token.tok {
            Tok::Ident(_) => Ok((vec![self.test(depth)?], false)),
            Tok::LParen => {
                let open = self.token.pos;
                self.advance()?;
                let mut tests = Vec::new();
                loop {
                    if !matches!(self.token.tok, Tok::Ident(_)) {
                        return Err(self.unexpected("a test"));
                    }
                    tests.push(self.test(depth)?);
                    match self.token.tok {
                        Tok::Comma => {
                            self.advance()?;
                        }
                        Tok::RParen => {
                            self.advance()?;
                            break;
                        }
                        Tok::Eof => {
                            return Err(Diagnostic::new(
                                open,
                                Code::Syntax,
                                "test list is not closed with \")\"",
                            ));
                        }
                        _ => return Err(self.unexpected("\",\" or \")\" in the test list")),
                    }
                }
                Ok((tests, true))
            }
            _ => Ok((Vec::new(), false)),
        }
    }

    fn test(&mut self, depth: u32) -> ParseResult<RawTest> {
        let Token {
            tok: Tok::Ident(name),
            pos,
        } = self.advance()?
        else {
            unreachable!("test() is called on an identifier");
        };
        if depth + 1 > self.max_depth {
            return Err(Diagnostic::new(
                pos,
                Code::TooDeep,
                format!("tests are nested more than {} deep", self.max_depth),
            ));
        }
        self.count_node(pos)?;
        let args = self.arguments()?;
        let (tests, test_list) = self.optional_tests(depth + 1)?;
        Ok(RawTest {
            name,
            pos,
            args,
            tests,
            test_list,
        })
    }
}

fn describe(tok: &Tok) -> String {
    match tok {
        Tok::Ident(name) => format!("\"{name}\""),
        Tok::Tag(tag) => format!("\":{tag}\""),
        Tok::Number(n) => format!("the number {n}"),
        Tok::Str(_) => "a string".to_owned(),
        Tok::LBracket => "\"[\"".to_owned(),
        Tok::RBracket => "\"]\"".to_owned(),
        Tok::LParen => "\"(\"".to_owned(),
        Tok::RParen => "\")\"".to_owned(),
        Tok::LBrace => "\"{\"".to_owned(),
        Tok::RBrace => "\"}\"".to_owned(),
        Tok::Comma => "\",\"".to_owned(),
        Tok::Semicolon => "\";\"".to_owned(),
        Tok::Eof => "the end of the script".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(src: &str) -> Vec<RawCommand> {
        parse(src, 32, 10_000).unwrap_or_else(|e| panic!("{src}: {e}"))
    }

    fn err(src: &str) -> Diagnostic {
        parse(src, 32, 10_000).unwrap_err()
    }

    #[test]
    fn commands_tests_and_blocks() {
        let cmds = ok(
            "if anyof (not exists [\"From\",\"Date\"], header :contains \"from\" \"x\") { discard; } else { keep; }",
        );
        assert_eq!(cmds.len(), 2);
        assert_eq!(cmds[0].name, "if");
        assert!(!cmds[0].test_list);
        assert_eq!(cmds[0].tests[0].name, "anyof");
        assert!(cmds[0].tests[0].test_list);
        assert_eq!(cmds[0].tests[0].tests.len(), 2);
        assert_eq!(cmds[0].tests[0].tests[0].tests[0].name, "exists");
        assert_eq!(cmds[1].block.as_ref().unwrap()[0].name, "keep");
    }

    #[test]
    fn syntax_errors_have_positions() {
        let e = err("keep");
        assert_eq!((e.code, e.line, e.column), (Code::Syntax, 1, 5));
        let e = err("if true {\r\n  keep;\r\n");
        assert_eq!((e.code, e.line, e.column), (Code::Syntax, 1, 9));
        let e = err("keep; }");
        assert_eq!((e.code, e.column), (Code::Syntax, 7));
        let e = err("fileinto [\"a\" \"b\"];");
        assert_eq!((e.code, e.column), (Code::Syntax, 15));
        let e = err("if anyof (true, ) {}");
        assert_eq!((e.code, e.column), (Code::Syntax, 17));
        let e = err("\"x\";");
        assert_eq!(e.code, Code::Syntax);
        let e = err("if anyof () {}");
        assert_eq!(e.code, Code::Syntax);
    }

    #[test]
    fn depth_and_node_limits() {
        let nested = |n: usize| format!("{}{}", "if true {".repeat(n), "}".repeat(n));
        ok(&nested(32));
        let e = err(&nested(33));
        assert_eq!(e.code, Code::TooDeep);
        let tests = |n: usize| {
            format!(
                "if {}true{} {{}}",
                "anyof(".repeat(n - 1),
                ")".repeat(n - 1)
            )
        };
        ok(&tests(32));
        assert_eq!(err(&tests(33)).code, Code::TooDeep);
        let nots = |n: usize| format!("if {}true {{}}", "not ".repeat(n - 1));
        ok(&nots(32));
        assert_eq!(err(&nots(33)).code, Code::TooDeep);
        let many = "keep;".repeat(10);
        assert!(parse(&many, 32, 10).is_ok());
        let e = parse(&many, 32, 9).unwrap_err();
        assert_eq!((e.code, e.column), (Code::TooManyNodes, 46));
        // A pathological nesting never overflows the stack.
        assert_eq!(err(&"anyof(".repeat(100_000)).code, Code::TooDeep);
        assert_eq!(
            err(&format!("if {}", "anyof(".repeat(100_000))).code,
            Code::TooDeep
        );
        assert_eq!(err(&"if true {".repeat(100_000)).code, Code::TooDeep);
    }
}
