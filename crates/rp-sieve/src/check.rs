//! The checker: commands, tests, tagged arguments, `require`, extension
//! rules and limits (RFC 5228 and the extensions of docs/sieve.md 2.2).
//! It turns the untyped tree into [`crate::ast`] and collects every error
//! it finds, so a script gets all its diagnostics at once.

use std::collections::BTreeSet;

use crate::CompileLimits;
use crate::address::sieve_address;
use crate::ast::*;
use crate::compare::{Comparator, MatchType, Relation};
use crate::diag::{Code, Diagnostic, Pos};
use crate::extensions::{Extensions, NAMES, bit};
use crate::parser::{RawArg, RawCommand, RawString, RawTest};
use crate::strings::{BadReference, decode_encoded, is_identifier, template};

/// Bounds of `vacation :days` and `:seconds` (docs/sieve.md 2.5).
pub(crate) const MIN_DAYS: u64 = 1;
pub(crate) const MAX_DAYS: u64 = 30;
pub(crate) const DEFAULT_DAYS: u64 = 7;
pub(crate) const MIN_SECONDS: u64 = 3_600;
pub(crate) const MAX_SECONDS: u64 = 2_592_000;

/// A `fileinto` whose target is known at compile time.
#[derive(Clone, Debug)]
pub(crate) struct LiteralTarget {
    pub mailbox: String,
    pub mailbox_id: Option<String>,
    pub special_use: Option<String>,
    pub create: bool,
    pub pos: Pos,
}

pub(crate) struct Checked {
    pub commands: Vec<Command>,
    pub required: u32,
    pub targets: Vec<LiteralTarget>,
    pub warnings: Vec<Diagnostic>,
}

pub(crate) struct Checker<'a> {
    available: Extensions,
    required: u32,
    limits: &'a CompileLimits,
    run_mode: bool,
    errors: Vec<Diagnostic>,
    warnings: Vec<Diagnostic>,
    variables: BTreeSet<String>,
    redirects: u32,
    targets: Vec<LiteralTarget>,
}

pub(crate) fn check(
    raw: Vec<RawCommand>,
    available: Extensions,
    limits: &CompileLimits,
    run_mode: bool,
) -> Result<Checked, Vec<Diagnostic>> {
    let mut checker = Checker {
        available,
        required: 0,
        limits,
        run_mode,
        errors: Vec::new(),
        warnings: Vec::new(),
        variables: BTreeSet::new(),
        redirects: 0,
        targets: Vec::new(),
    };
    let commands = checker.block(raw, true);
    if checker.errors.is_empty() {
        Ok(Checked {
            commands,
            required: checker.required,
            targets: checker.targets,
            warnings: checker.warnings,
        })
    } else {
        Err(checker.errors)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArgKind {
    Flag,
    Str,
    List,
    Num,
}

struct TagSpec {
    name: &'static str,
    kind: ArgKind,
    /// Extension bits the tag needs, 0 for the base language.
    ext: u32,
}

const fn tag(name: &'static str, kind: ArgKind, ext: u32) -> TagSpec {
    TagSpec { name, kind, ext }
}

const COMPARATOR: &[TagSpec] = &[tag("comparator", ArgKind::Str, 0)];
const MATCH_TYPE: &[TagSpec] = &[
    tag("is", ArgKind::Flag, 0),
    tag("contains", ArgKind::Flag, 0),
    tag("matches", ArgKind::Flag, 0),
    tag("count", ArgKind::Str, bit::RELATIONAL),
    tag("value", ArgKind::Str, bit::RELATIONAL),
];
const ADDRESS_PART: &[TagSpec] = &[
    tag("all", ArgKind::Flag, 0),
    tag("localpart", ArgKind::Flag, 0),
    tag("domain", ArgKind::Flag, 0),
    tag("user", ArgKind::Flag, bit::SUBADDRESS),
    tag("detail", ArgKind::Flag, bit::SUBADDRESS),
];
const INDEX: &[TagSpec] = &[
    tag("index", ArgKind::Num, bit::INDEX),
    tag("last", ArgKind::Flag, bit::INDEX),
];
const ZONE: &[TagSpec] = &[
    tag("zone", ArgKind::Str, 0),
    tag("originalzone", ArgKind::Flag, 0),
];
const CURRENT_ZONE: &[TagSpec] = &[tag("zone", ArgKind::Str, 0)];
const SIZE: &[TagSpec] = &[
    tag("over", ArgKind::Flag, 0),
    tag("under", ArgKind::Flag, 0),
];
const BODY_TRANSFORM: &[TagSpec] = &[
    tag("raw", ArgKind::Flag, 0),
    tag("content", ArgKind::List, 0),
    tag("text", ArgKind::Flag, 0),
];
const KEEP: &[TagSpec] = &[tag("flags", ArgKind::List, bit::IMAP4FLAGS)];
const REDIRECT: &[TagSpec] = &[tag("copy", ArgKind::Flag, bit::COPY)];
const FILEINTO: &[TagSpec] = &[
    tag("copy", ArgKind::Flag, bit::COPY),
    tag("flags", ArgKind::List, bit::IMAP4FLAGS),
    tag("create", ArgKind::Flag, bit::MAILBOX),
    tag("mailboxid", ArgKind::Str, bit::MAILBOXID),
    tag("specialuse", ArgKind::Str, bit::SPECIAL_USE),
];
const VACATION: &[TagSpec] = &[
    tag("days", ArgKind::Num, 0),
    tag("seconds", ArgKind::Num, bit::VACATION_SECONDS),
    tag("subject", ArgKind::Str, 0),
    tag("from", ArgKind::Str, 0),
    tag("addresses", ArgKind::List, 0),
    tag("mime", ArgKind::Flag, 0),
    tag("handle", ArgKind::Str, 0),
];
const SET: &[TagSpec] = &[
    tag("lower", ArgKind::Flag, 0),
    tag("upper", ArgKind::Flag, 0),
    tag("lowerfirst", ArgKind::Flag, 0),
    tag("upperfirst", ArgKind::Flag, 0),
    tag("quotewildcard", ArgKind::Flag, 0),
    tag("length", ArgKind::Flag, 0),
];

/// A tagged argument as written, with its value if it takes one.
struct Tagged {
    name: &'static str,
    pos: Pos,
    value: Option<RawArg>,
}

/// The arguments of one command or test, split into tags and positional
/// arguments.
struct Args {
    tags: Vec<Tagged>,
    positional: Vec<RawArg>,
}

impl Args {
    fn has(&self, name: &str) -> bool {
        self.tags.iter().any(|t| t.name == name)
    }

    fn get(&self, name: &str) -> Option<&Tagged> {
        self.tags.iter().find(|t| t.name == name)
    }

    fn take(&mut self, name: &str) -> Option<Tagged> {
        let i = self.tags.iter().position(|t| t.name == name)?;
        Some(self.tags.remove(i))
    }
}

/// The capability a bit belongs to, for messages.
fn ext_name(bits: u32) -> &'static str {
    NAMES
        .iter()
        .enumerate()
        .find(|(i, _)| bits & (1 << i) != 0)
        .map_or("?", |(_, n)| n)
}

impl Checker<'_> {
    fn error(&mut self, pos: Pos, code: Code, message: impl Into<String>) {
        self.errors.push(Diagnostic::new(pos, code, message));
    }

    fn warn(&mut self, pos: Pos, code: Code, message: impl Into<String>) {
        self.warnings.push(Diagnostic::new(pos, code, message));
    }

    fn has(&self, ext: u32) -> bool {
        self.required & ext == ext
    }

    /// Reports a missing `require`; returns false then.
    fn needs(&mut self, ext: u32, pos: Pos, what: &str) -> bool {
        if self.has(ext) {
            return true;
        }
        let name = ext_name(ext);
        self.error(
            pos,
            Code::MissingRequire,
            format!("{what} needs require \"{name}\""),
        );
        false
    }

    // --- blocks and control ----------------------------------------------

    fn block(&mut self, raw: Vec<RawCommand>, top: bool) -> Vec<Command> {
        let mut out: Vec<Command> = Vec::new();
        let mut requires_allowed = top;
        // The last command is an if/elsif chain that may continue.
        let mut chain_open = false;
        for cmd in raw {
            let name = cmd.name.clone();
            if name == "require" {
                if !requires_allowed {
                    self.error(
                        cmd.pos,
                        Code::MisplacedCommand,
                        "require must come before every other command",
                    );
                } else {
                    self.require(cmd);
                }
                continue;
            }
            requires_allowed = false;
            match name.as_str() {
                "if" => {
                    chain_open = false;
                    let pos = cmd.pos;
                    if let Some((test, body)) = self.conditional(cmd) {
                        out.push(Command {
                            pos,
                            kind: CommandKind::If {
                                branches: vec![(test, body)],
                                otherwise: None,
                            },
                        });
                        chain_open = true;
                    }
                }
                "elsif" | "else" => {
                    let pos = cmd.pos;
                    if !chain_open {
                        self.error(
                            pos,
                            Code::MisplacedCommand,
                            format!("{name} must follow if or elsif"),
                        );
                        // Still check its contents.
                        if name == "elsif" {
                            self.conditional(cmd);
                        } else {
                            self.otherwise(cmd);
                        }
                        continue;
                    }
                    let branch = if name == "elsif" {
                        self.conditional(cmd).map(|(t, b)| (Some(t), b))
                    } else {
                        self.otherwise(cmd).map(|b| (None, b))
                    };
                    if name == "else" {
                        chain_open = false;
                    }
                    if let (
                        Some((test, body)),
                        Some(Command {
                            kind:
                                CommandKind::If {
                                    branches,
                                    otherwise,
                                },
                            ..
                        }),
                    ) = (branch, out.last_mut())
                    {
                        match test {
                            Some(test) => branches.push((test, body)),
                            None => *otherwise = Some(body),
                        }
                    }
                }
                _ => {
                    chain_open = false;
                    if let Some(c) = self.action(cmd) {
                        out.push(c);
                    }
                }
            }
        }
        out
    }

    fn require(&mut self, cmd: RawCommand) {
        let pos = cmd.pos;
        if cmd.block.is_some() || !cmd.tests.is_empty() {
            self.error(pos, Code::BadArgument, "require takes only a string list");
            return;
        }
        let mut args = cmd.args.into_iter();
        let (Some(RawArg::Strings { items, .. }), None) = (args.next(), args.next()) else {
            self.error(
                pos,
                Code::BadArgument,
                "require takes one string list of capabilities",
            );
            return;
        };
        for item in items {
            let name = item.value.as_str();
            if matches!(name, "comparator-i;octet" | "comparator-i;ascii-casemap") {
                continue;
            }
            let b = crate::extensions::bit_of(name);
            if b != 0 && self.available.has(b) {
                self.required |= b;
                if b == bit::VACATION_SECONDS {
                    // RFC 6131 §2: "vacation-seconds" implies "vacation".
                    self.required |= bit::VACATION;
                }
            } else {
                self.error(
                    item.pos,
                    Code::UnsupportedExtension,
                    format!("unsupported extension \"{name}\""),
                );
            }
        }
    }

    /// `if`/`elsif`: one test and a block.
    fn conditional(&mut self, cmd: RawCommand) -> Option<(Test, Vec<Command>)> {
        let pos = cmd.pos;
        let name = cmd.name.clone();
        if !cmd.args.is_empty() {
            self.error(
                cmd.args[0].pos(),
                Code::BadArgument,
                format!("{name} takes a test and a block"),
            );
        }
        let block = match cmd.block {
            Some(b) => Some(self.block(b, false)),
            None => {
                self.error(pos, Code::BadArgument, format!("{name} needs a block"));
                None
            }
        };
        let test = match (cmd.test_list, cmd.tests.len()) {
            (false, 1) => self.test(cmd.tests.into_iter().next()?),
            _ => {
                self.error(
                    pos,
                    Code::BadArgument,
                    format!("{name} takes exactly one test"),
                );
                None
            }
        };
        Some((test?, block?))
    }

    fn otherwise(&mut self, cmd: RawCommand) -> Option<Vec<Command>> {
        if !cmd.args.is_empty() || !cmd.tests.is_empty() {
            self.error(cmd.pos, Code::BadArgument, "else takes only a block");
        }
        match cmd.block {
            Some(b) => Some(self.block(b, false)),
            None => {
                self.error(cmd.pos, Code::BadArgument, "else needs a block");
                None
            }
        }
    }

    // --- arguments --------------------------------------------------------

    /// Splits arguments into tags (by `specs`) and positional arguments,
    /// reporting unknown, repeated and misplaced tags.
    fn args(&mut self, what: &str, raw: Vec<RawArg>, specs: &[&[TagSpec]]) -> Option<Args> {
        let mut out = Args {
            tags: Vec::new(),
            positional: Vec::new(),
        };
        let mut ok = true;
        let mut iter = raw.into_iter().peekable();
        while let Some(arg) = iter.next() {
            let RawArg::Tag(name, pos) = arg else {
                out.positional.push(arg);
                continue;
            };
            if !out.positional.is_empty() {
                self.error(
                    pos,
                    Code::BadArgument,
                    format!("\":{name}\" must come before the other arguments of {what}"),
                );
                ok = false;
                continue;
            }
            let Some(spec) = specs.iter().flat_map(|s| s.iter()).find(|s| s.name == name) else {
                self.error(
                    pos,
                    Code::UnknownTag,
                    format!("unknown tag \":{name}\" for {what}"),
                );
                ok = false;
                continue;
            };
            if spec.ext != 0 && !self.needs(spec.ext, pos, &format!("\":{name}\"")) {
                ok = false;
            }
            if out.has(spec.name) {
                self.error(
                    pos,
                    Code::BadArgument,
                    format!("\":{name}\" is given twice"),
                );
                ok = false;
            }
            let value = match spec.kind {
                ArgKind::Flag => None,
                kind => {
                    let fits = match iter.peek() {
                        Some(RawArg::Number(..)) => kind == ArgKind::Num,
                        Some(RawArg::Strings { list, items, .. }) => {
                            kind == ArgKind::List
                                || (kind == ArgKind::Str && !*list && items.len() == 1)
                        }
                        _ => false,
                    };
                    if !fits {
                        let wanted = match kind {
                            ArgKind::Num => "a number",
                            ArgKind::Str => "a string",
                            _ => "a string list",
                        };
                        self.error(
                            pos,
                            Code::BadArgument,
                            format!("\":{name}\" needs {wanted}"),
                        );
                        ok = false;
                        continue;
                    }
                    iter.next()
                }
            };
            out.tags.push(Tagged {
                name: spec.name,
                pos,
                value,
            });
        }
        ok.then_some(out)
    }

    /// Checks the positional arguments against `kinds`.
    fn positional(&mut self, what: &str, pos: Pos, args: &[RawArg], kinds: &[ArgKind]) -> bool {
        if args.len() != kinds.len() {
            let n = kinds.len();
            let s = if n == 1 { "" } else { "s" };
            self.error(
                args.get(n).map_or(pos, RawArg::pos),
                Code::BadArgument,
                format!(
                    "{what} takes {n} positional argument{s}, not {}",
                    args.len()
                ),
            );
            return false;
        }
        let mut ok = true;
        for (arg, kind) in args.iter().zip(kinds) {
            let fits = match arg {
                RawArg::Number(..) => *kind == ArgKind::Num,
                RawArg::Strings { list, items, .. } => {
                    *kind == ArgKind::List || (*kind == ArgKind::Str && !*list && items.len() == 1)
                }
                RawArg::Tag(..) => false,
            };
            if !fits {
                let wanted = match kind {
                    ArgKind::Num => "a number",
                    ArgKind::Str => "a single string",
                    _ => "a string list",
                };
                self.error(
                    arg.pos(),
                    Code::BadArgument,
                    format!("{what} needs {wanted} here"),
                );
                ok = false;
            }
        }
        ok
    }

    fn no_block_or_test(&mut self, what: &str, cmd: &RawCommand) -> bool {
        let mut ok = true;
        if cmd.block.is_some() {
            self.error(
                cmd.pos,
                Code::BadArgument,
                format!("{what} does not take a block"),
            );
            ok = false;
        }
        if !cmd.tests.is_empty() {
            self.error(
                cmd.tests[0].pos,
                Code::BadArgument,
                format!("{what} does not take a test"),
            );
            ok = false;
        }
        ok
    }

    fn string(&mut self, raw: RawString) -> Option<Str> {
        if raw.value.len() > self.limits.max_string {
            self.error(
                raw.pos,
                Code::TooLarge,
                format!("string is longer than {} bytes", self.limits.max_string),
            );
            return None;
        }
        let value = if self.has(bit::ENCODED_CHARACTER) {
            match decode_encoded(&raw.value) {
                Ok(v) => v,
                Err(e) => {
                    self.error(raw.pos, Code::BadEncodedCharacter, e.message);
                    return None;
                }
            }
        } else {
            raw.value
        };
        let parts = if self.has(bit::VARIABLES) {
            match template(&value) {
                Ok(parts) => parts,
                Err(BadReference::Namespace { name, .. }) => {
                    self.error(
                        raw.pos,
                        Code::BadArgument,
                        format!("unknown variable namespace in \"${{{name}}}\""),
                    );
                    return None;
                }
                Err(BadReference::MatchIndex { name, .. }) => {
                    self.error(
                        raw.pos,
                        Code::BadArgument,
                        format!("match variable \"${{{name}}}\" is not supported (at most ${{9}})"),
                    );
                    return None;
                }
            }
        } else {
            None
        };
        Some(Str {
            raw: value,
            parts,
            pos: raw.pos,
        })
    }

    fn strings(&mut self, arg: RawArg) -> Option<StrList> {
        let RawArg::Strings { items, .. } = arg else {
            return None;
        };
        let mut out = Vec::with_capacity(items.len());
        let mut ok = true;
        for item in items {
            match self.string(item) {
                Some(s) => out.push(s),
                None => ok = false,
            }
        }
        ok.then_some(out)
    }

    fn single(&mut self, arg: RawArg) -> Option<Str> {
        self.strings(arg).and_then(|mut v| v.pop())
    }

    fn tag_string(&mut self, args: &mut Args, name: &str) -> Option<Option<Str>> {
        match args.take(name) {
            Some(Tagged { value: Some(v), .. }) => self.single(v).map(Some),
            _ => Some(None),
        }
    }

    fn tag_list(&mut self, args: &mut Args, name: &str) -> Option<Option<StrList>> {
        match args.take(name) {
            Some(Tagged { value: Some(v), .. }) => self.strings(v).map(Some),
            _ => Some(None),
        }
    }

    fn tag_number(args: &Args, name: &str) -> Option<u64> {
        match args.get(name) {
            Some(Tagged {
                value: Some(RawArg::Number(n, _)),
                ..
            }) => Some(*n),
            _ => None,
        }
    }

    /// At most one of `names` may be given.
    fn exclusive(&mut self, args: &Args, names: &[&str], what: &str) -> bool {
        let given: Vec<&Tagged> = args
            .tags
            .iter()
            .filter(|t| names.contains(&t.name))
            .collect();
        if given.len() > 1 {
            let pos = given[1].pos;
            self.error(
                pos,
                Code::IncompatibleArguments,
                format!("only one {what} may be given"),
            );
            return false;
        }
        true
    }

    /// A string that must be known at compile time.
    fn constant<'s>(&mut self, s: &'s Str, what: &str) -> Option<&'s str> {
        let value = s.constant();
        if value.is_none() {
            self.error(
                s.pos,
                Code::BadArgument,
                format!("{what} cannot contain variables"),
            );
        }
        value
    }

    /// COMPARATOR and MATCH-TYPE.
    fn matcher(&mut self, args: &mut Args) -> Option<Matcher> {
        let mut ok = self.exclusive(
            args,
            &["is", "contains", "matches", "count", "value"],
            "match type",
        );
        let comparator = match self.tag_string(args, "comparator")? {
            None => Comparator::AsciiCasemap,
            Some(name) => {
                let value = self.constant(&name, "a comparator name")?.to_owned();
                match Comparator::from_name(&value) {
                    Some(Comparator::AsciiNumeric) if !self.has(bit::ASCII_NUMERIC) => {
                        self.error(
                            name.pos,
                            Code::MissingRequire,
                            "comparator \"i;ascii-numeric\" needs require \"comparator-i;ascii-numeric\"",
                        );
                        return None;
                    }
                    Some(c) => c,
                    None => {
                        self.error(
                            name.pos,
                            Code::UnknownComparator,
                            format!("unknown comparator \"{value}\""),
                        );
                        return None;
                    }
                }
            }
        };
        let mut kind = MatchType::Is;
        for name in ["contains", "matches"] {
            if let Some(t) = args.get(name) {
                kind = if name == "contains" {
                    MatchType::Contains
                } else {
                    MatchType::Matches
                };
                if !comparator.substring() {
                    let pos = t.pos;
                    self.error(
                        pos,
                        Code::BadArgument,
                        format!("comparator \"i;ascii-numeric\" cannot be used with \":{name}\""),
                    );
                    ok = false;
                }
            }
        }
        for name in ["count", "value"] {
            if let Some(op) = self.tag_string(args, name)? {
                let value = self.constant(&op, "a relational operator")?.to_owned();
                match Relation::from_name(&value) {
                    Some(rel) => {
                        kind = if name == "count" {
                            MatchType::Count(rel)
                        } else {
                            MatchType::Value(rel)
                        }
                    }
                    None => {
                        self.error(
                            op.pos,
                            Code::BadArgument,
                            format!("\":{name}\" needs one of \"gt\", \"ge\", \"lt\", \"le\", \"eq\", \"ne\", not \"{value}\""),
                        );
                        ok = false;
                    }
                }
            }
        }
        ok.then_some(Matcher { kind, comparator })
    }

    fn address_part(&mut self, args: &Args) -> Option<AddressPart> {
        if !self.exclusive(
            args,
            &["all", "localpart", "domain", "user", "detail"],
            "address part",
        ) {
            return None;
        }
        Some(if args.has("localpart") {
            AddressPart::LocalPart
        } else if args.has("domain") {
            AddressPart::Domain
        } else if args.has("user") {
            AddressPart::User
        } else if args.has("detail") {
            AddressPart::Detail
        } else {
            AddressPart::All
        })
    }

    fn index(&mut self, args: &Args) -> Option<Option<Index>> {
        let last = args.get("last").map(|t| t.pos);
        match (Self::tag_number(args, "index"), last) {
            (None, Some(pos)) => {
                self.error(pos, Code::BadArgument, "\":last\" needs \":index\"");
                None
            }
            (Some(0), _) => {
                let pos = args.get("index").map_or(Pos::START, |t| t.pos);
                self.error(pos, Code::BadArgument, "\":index\" counts from 1");
                None
            }
            (Some(n), last) => Some(Some(Index {
                n,
                last: last.is_some(),
            })),
            (None, None) => Some(None),
        }
    }

    fn zone(&mut self, args: &mut Args) -> Option<Zone> {
        if !self.exclusive(
            args,
            &["zone", "originalzone"],
            "of \":zone\" and \":originalzone\"",
        ) {
            return None;
        }
        if args.has("originalzone") {
            return Some(Zone::Original);
        }
        match self.tag_string(args, "zone")? {
            Some(z) => {
                if let Some(value) = z.constant()
                    && crate::date::parse_zone(value).is_none()
                {
                    self.error(
                        z.pos,
                        Code::BadArgument,
                        format!("\"{value}\" is not a time zone like \"+0100\""),
                    );
                    return None;
                }
                Some(Zone::Fixed(z))
            }
            None => Some(Zone::Local),
        }
    }

    fn date_part(&mut self, part: &Str) -> bool {
        if let Some(value) = part.constant()
            && crate::date::DatePart::from_name(value).is_none()
        {
            self.error(
                part.pos,
                Code::BadArgument,
                format!("unknown date part \"{value}\""),
            );
            return false;
        }
        true
    }

    // --- actions ----------------------------------------------------------

    fn action(&mut self, cmd: RawCommand) -> Option<Command> {
        let pos = cmd.pos;
        let name = cmd.name.clone();
        let (specs, ext): (&[&[TagSpec]], u32) = match name.as_str() {
            "keep" => (&[KEEP], 0),
            "discard" | "stop" => (&[], 0),
            "redirect" => (&[REDIRECT], 0),
            "fileinto" => (&[FILEINTO], bit::FILEINTO),
            "reject" => (&[], bit::REJECT),
            "ereject" => (&[], bit::EREJECT),
            "vacation" => (&[VACATION], bit::VACATION),
            "setflag" | "addflag" | "removeflag" => (&[], bit::IMAP4FLAGS),
            "set" => (&[SET], bit::VARIABLES),
            _ => {
                let code = if is_test_name(&name) {
                    "is a test, not a command"
                } else {
                    ""
                };
                let message = if code.is_empty() {
                    format!("unknown command \"{name}\"")
                } else {
                    format!("unknown command \"{name}\" (\"{name}\" {code})")
                };
                self.error(pos, Code::UnknownCommand, message);
                return None;
            }
        };
        if ext != 0 && !self.needs(ext, pos, &format!("\"{name}\"")) {
            return None;
        }
        if self.run_mode
            && matches!(
                name.as_str(),
                "redirect" | "reject" | "ereject" | "vacation"
            )
        {
            self.error(
                pos,
                Code::NotAllowedInRun,
                format!("\"{name}\" cannot run on stored mail"),
            );
            return None;
        }
        if !self.no_block_or_test(&format!("\"{name}\""), &cmd) {
            return None;
        }
        let what = format!("\"{name}\"");
        let mut args = self.args(&what, cmd.args, specs)?;
        let kind = match name.as_str() {
            "keep" => {
                if !self.positional(&what, pos, &args.positional, &[]) {
                    return None;
                }
                CommandKind::Keep {
                    flags: self.tag_list(&mut args, "flags")?,
                }
            }
            "discard" | "stop" => {
                if !self.positional(&what, pos, &args.positional, &[]) {
                    return None;
                }
                if name == "stop" {
                    CommandKind::Stop
                } else {
                    CommandKind::Discard
                }
            }
            "redirect" => {
                if !self.positional(&what, pos, &args.positional, &[ArgKind::Str]) {
                    return None;
                }
                let address = self.single(args.positional.pop()?)?;
                if let Some(value) = address.constant()
                    && sieve_address(value).is_none()
                {
                    self.error(
                        address.pos,
                        Code::BadArgument,
                        format!("\"{value}\" is not a valid address"),
                    );
                    return None;
                }
                self.redirects += 1;
                if self.redirects == self.limits.max_redirects + 1 {
                    let max = self.limits.max_redirects;
                    self.warn(
                        pos,
                        Code::RedirectLimit,
                        format!(
                            "at most {max} redirects are done per message; the others are ignored"
                        ),
                    );
                }
                CommandKind::Redirect {
                    address,
                    copy: args.has("copy"),
                }
            }
            "fileinto" => self.fileinto(pos, &what, args)?,
            "reject" | "ereject" => {
                if !self.positional(&what, pos, &args.positional, &[ArgKind::Str]) {
                    return None;
                }
                CommandKind::Reject {
                    reason: self.single(args.positional.pop()?)?,
                    extended: name == "ereject",
                }
            }
            "vacation" => self.vacation(pos, &what, args)?,
            "setflag" | "addflag" | "removeflag" => {
                let op = match name.as_str() {
                    "setflag" => FlagOp::Set,
                    "addflag" => FlagOp::Add,
                    _ => FlagOp::Remove,
                };
                let (variable, flags) = self.flag_args(pos, &what, args.positional)?;
                CommandKind::Flag {
                    op,
                    variable,
                    flags,
                }
            }
            "set" => self.set(pos, &what, args)?,
            _ => unreachable!("handled above"),
        };
        Some(Command { pos, kind })
    }

    fn fileinto(&mut self, pos: Pos, what: &str, mut args: Args) -> Option<CommandKind> {
        let ok = self.exclusive(
            &args,
            &["mailboxid", "specialuse"],
            "of \":mailboxid\" and \":specialuse\"",
        );
        if !self.positional(what, pos, &args.positional, &[ArgKind::Str]) || !ok {
            return None;
        }
        let create = args.has("create");
        if self.run_mode && create {
            let tag_pos = args.get("create").map_or(pos, |t| t.pos);
            self.error(
                tag_pos,
                Code::NotAllowedInRun,
                "\":create\" cannot run on stored mail",
            );
            return None;
        }
        let mailbox = self.single(args.positional.pop()?)?;
        if let Some(value) = mailbox.constant()
            && !valid_mailbox_name(value)
        {
            self.error(
                mailbox.pos,
                Code::BadArgument,
                format!("\"{value}\" is not a valid mailbox name"),
            );
            return None;
        }
        let mailbox_id = self.tag_string(&mut args, "mailboxid")?;
        let special_use = self.tag_string(&mut args, "specialuse")?;
        if let Some(value) = special_use.as_ref().and_then(Str::constant)
            && !valid_special_use(value)
        {
            let p = special_use.as_ref().map_or(pos, |s| s.pos);
            self.error(
                p,
                Code::BadArgument,
                format!("\"{value}\" is not a special-use attribute like \"\\\\Junk\""),
            );
            return None;
        }
        // Only fully literal targets can be checked at upload.
        let literal = |s: &Option<Str>| match s {
            None => Some(None),
            Some(s) => s.constant().map(|v| Some(v.to_owned())),
        };
        if let (Some(name), Some(id), Some(use_attr)) = (
            mailbox.constant(),
            literal(&mailbox_id),
            literal(&special_use),
        ) {
            self.targets.push(LiteralTarget {
                mailbox: name.to_owned(),
                mailbox_id: id,
                special_use: use_attr,
                create,
                pos: mailbox.pos,
            });
        }
        Some(CommandKind::FileInto {
            mailbox,
            copy: args.has("copy"),
            flags: self.tag_list(&mut args, "flags")?,
            create,
            mailbox_id,
            special_use,
        })
    }

    fn vacation(&mut self, pos: Pos, what: &str, mut args: Args) -> Option<CommandKind> {
        if !self.exclusive(&args, &["days", "seconds"], "of \":days\" and \":seconds\"")
            || !self.positional(what, pos, &args.positional, &[ArgKind::Str])
        {
            return None;
        }
        let days = Self::tag_number(&args, "days");
        let seconds = Self::tag_number(&args, "seconds");
        if let (Some(d), Some(t)) = (days, args.get("days"))
            && !(MIN_DAYS..=MAX_DAYS).contains(&d)
        {
            let used = d.clamp(MIN_DAYS, MAX_DAYS);
            self.warn(
                t.pos,
                Code::VacationClamped,
                format!(":days {d} is outside 1 to 30; {used} is used"),
            );
        }
        if let (Some(s), Some(t)) = (seconds, args.get("seconds"))
            && !(MIN_SECONDS..=MAX_SECONDS).contains(&s)
        {
            let used = s.clamp(MIN_SECONDS, MAX_SECONDS);
            self.warn(
                t.pos,
                Code::VacationClamped,
                format!(":seconds {s} is outside 3600 to 2592000; {used} is used"),
            );
        }
        let subject = self.tag_string(&mut args, "subject")?;
        let from = self.tag_string(&mut args, "from")?;
        if let Some(value) = from.as_ref().and_then(Str::constant)
            && sieve_address(value).is_none()
        {
            let p = from.as_ref().map_or(pos, |s| s.pos);
            self.error(
                p,
                Code::BadArgument,
                format!("\"{value}\" is not a valid address"),
            );
            return None;
        }
        let addresses = self.tag_list(&mut args, "addresses")?.unwrap_or_default();
        let handle = self.tag_string(&mut args, "handle")?;
        let reason = self.single(args.positional.pop()?)?;
        Some(CommandKind::Vacation(Box::new(Vacation {
            days,
            seconds,
            subject,
            from,
            addresses,
            mime: args.has("mime"),
            handle,
            reason,
        })))
    }

    /// `[<variablename: string>] <list-of-flags: string-list>`.
    fn flag_args(
        &mut self,
        pos: Pos,
        what: &str,
        mut positional: Vec<RawArg>,
    ) -> Option<(Option<Str>, StrList)> {
        let kinds: &[ArgKind] = if positional.len() == 2 {
            &[ArgKind::Str, ArgKind::List]
        } else {
            &[ArgKind::List]
        };
        if !self.positional(what, pos, &positional, kinds) {
            return None;
        }
        let flags = self.strings(positional.pop()?)?;
        let variable = match positional.pop() {
            Some(arg) => {
                if !self.needs(bit::VARIABLES, arg.pos(), "a variable name") {
                    return None;
                }
                let name = self.single(arg)?;
                self.variable_name(&name)?;
                Some(name)
            }
            None => None,
        };
        Some((variable, flags))
    }

    /// A settable variable name: a constant identifier (RFC 5229 §4).
    fn variable_name(&mut self, name: &Str) -> Option<String> {
        let value = self.constant(name, "a variable name")?;
        if !is_identifier(value) {
            self.error(
                name.pos,
                Code::BadArgument,
                format!("\"{value}\" is not a variable name that can be set"),
            );
            return None;
        }
        let lower = value.to_ascii_lowercase();
        if !self.variables.contains(&lower) {
            if self.variables.len() as u64 >= u64::from(self.limits.max_variables) {
                let max = self.limits.max_variables;
                self.error(
                    name.pos,
                    Code::TooManyVariables,
                    format!("the script uses more than {max} variables"),
                );
                return None;
            }
            self.variables.insert(lower.clone());
        }
        Some(lower)
    }

    fn set(&mut self, pos: Pos, what: &str, mut args: Args) -> Option<CommandKind> {
        if !self.positional(what, pos, &args.positional, &[ArgKind::Str, ArgKind::Str]) {
            return None;
        }
        let mut modifiers: Vec<(Modifier, Pos)> = Vec::new();
        for t in &args.tags {
            let m = match t.name {
                "lower" => Modifier::Lower,
                "upper" => Modifier::Upper,
                "lowerfirst" => Modifier::LowerFirst,
                "upperfirst" => Modifier::UpperFirst,
                "quotewildcard" => Modifier::QuoteWildcard,
                _ => Modifier::Length,
            };
            if modifiers
                .iter()
                .any(|(o, _)| o.precedence() == m.precedence())
            {
                self.error(
                    t.pos,
                    Code::IncompatibleArguments,
                    format!(
                        "\":{}\" cannot be combined with a modifier of the same kind",
                        t.name
                    ),
                );
                return None;
            }
            modifiers.push((m, t.pos));
        }
        modifiers.sort_by_key(|(m, _)| std::cmp::Reverse(m.precedence()));
        let value = self.single(args.positional.pop()?)?;
        let name = self.single(args.positional.pop()?)?;
        let name = self.variable_name(&name)?;
        args.tags.clear();
        Some(CommandKind::Set {
            name,
            modifiers: modifiers.into_iter().map(|(m, _)| m).collect(),
            value,
        })
    }

    // --- tests ------------------------------------------------------------

    fn test(&mut self, raw: RawTest) -> Option<Test> {
        let pos = raw.pos;
        let name = raw.name.clone();
        let what = format!("\"{name}\"");
        let needs_tests = matches!(name.as_str(), "not" | "allof" | "anyof");
        if !needs_tests && !raw.tests.is_empty() {
            self.error(
                raw.tests[0].pos,
                Code::BadArgument,
                format!("{what} does not take a test"),
            );
            return None;
        }
        let kind = match name.as_str() {
            "true" | "false" => {
                if let Some(a) = raw.args.first() {
                    self.error(
                        a.pos(),
                        Code::BadArgument,
                        format!("{what} takes no arguments"),
                    );
                    return None;
                }
                if name == "true" {
                    TestKind::True
                } else {
                    TestKind::False
                }
            }
            "not" => {
                if !raw.args.is_empty() || raw.test_list || raw.tests.len() != 1 {
                    self.error(pos, Code::BadArgument, "\"not\" takes exactly one test");
                    return None;
                }
                TestKind::Not(Box::new(self.test(raw.tests.into_iter().next()?)?))
            }
            "allof" | "anyof" => {
                if !raw.args.is_empty() || !raw.test_list {
                    self.error(
                        pos,
                        Code::BadArgument,
                        format!("{what} takes a test list in parentheses"),
                    );
                    return None;
                }
                let mut tests = Vec::new();
                let mut ok = true;
                for t in raw.tests {
                    match self.test(t) {
                        Some(t) => tests.push(t),
                        None => ok = false,
                    }
                }
                if !ok {
                    return None;
                }
                if name == "allof" {
                    TestKind::AllOf(tests)
                } else {
                    TestKind::AnyOf(tests)
                }
            }
            "exists" => {
                let mut args = self.args(&what, raw.args, &[])?;
                if !self.positional(&what, pos, &args.positional, &[ArgKind::List]) {
                    return None;
                }
                TestKind::Exists(self.strings(args.positional.pop()?)?)
            }
            "size" => {
                let args = self.args(&what, raw.args, &[SIZE])?;
                if !self.exclusive(&args, &["over", "under"], "of \":over\" and \":under\"")
                    || !self.positional(&what, pos, &args.positional, &[ArgKind::Num])
                {
                    return None;
                }
                let over = args.has("over");
                if !over && !args.has("under") {
                    self.error(
                        pos,
                        Code::BadArgument,
                        "\"size\" needs \":over\" or \":under\"",
                    );
                    return None;
                }
                let Some(RawArg::Number(limit, _)) = args.positional.first() else {
                    return None;
                };
                TestKind::Size {
                    over,
                    limit: *limit,
                }
            }
            "header" => {
                let mut args = self.args(&what, raw.args, &[COMPARATOR, MATCH_TYPE, INDEX])?;
                let matcher = self.matcher(&mut args);
                let index = self.index(&args);
                if !self.positional(
                    &what,
                    pos,
                    &args.positional,
                    &[ArgKind::List, ArgKind::List],
                ) {
                    return None;
                }
                let keys = self.strings(args.positional.pop()?)?;
                let names = self.strings(args.positional.pop()?)?;
                TestKind::Header {
                    matcher: matcher?,
                    index: index?,
                    names,
                    keys,
                }
            }
            "address" => {
                let mut args = self.args(
                    &what,
                    raw.args,
                    &[COMPARATOR, MATCH_TYPE, ADDRESS_PART, INDEX],
                )?;
                let matcher = self.matcher(&mut args);
                let part = self.address_part(&args);
                let index = self.index(&args);
                if !self.positional(
                    &what,
                    pos,
                    &args.positional,
                    &[ArgKind::List, ArgKind::List],
                ) {
                    return None;
                }
                let keys = self.strings(args.positional.pop()?)?;
                let headers = self.strings(args.positional.pop()?)?;
                TestKind::Address {
                    matcher: matcher?,
                    part: part?,
                    index: index?,
                    headers,
                    keys,
                }
            }
            "envelope" => {
                if !self.needs(bit::ENVELOPE, pos, &what) {
                    return None;
                }
                let mut args =
                    self.args(&what, raw.args, &[COMPARATOR, MATCH_TYPE, ADDRESS_PART])?;
                let matcher = self.matcher(&mut args);
                let part = self.address_part(&args);
                if !self.positional(
                    &what,
                    pos,
                    &args.positional,
                    &[ArgKind::List, ArgKind::List],
                ) {
                    return None;
                }
                let keys = self.strings(args.positional.pop()?)?;
                let parts = self.strings(args.positional.pop()?)?;
                for p in &parts {
                    if let Some(value) = p.constant()
                        && !matches!(value.to_ascii_lowercase().as_str(), "from" | "to")
                    {
                        self.error(
                            p.pos,
                            Code::BadArgument,
                            format!("unknown envelope part \"{value}\""),
                        );
                        return None;
                    }
                }
                TestKind::Envelope {
                    matcher: matcher?,
                    part: part?,
                    parts,
                    keys,
                }
            }
            "body" => {
                if !self.needs(bit::BODY, pos, &what) {
                    return None;
                }
                let mut args =
                    self.args(&what, raw.args, &[COMPARATOR, MATCH_TYPE, BODY_TRANSFORM])?;
                let matcher = self.matcher(&mut args);
                if !self.exclusive(&args, &["raw", "content", "text"], "body transform") {
                    return None;
                }
                let transform = if args.has("raw") {
                    Transform::Raw
                } else if let Some(types) = self.tag_list(&mut args, "content")? {
                    Transform::Content(types)
                } else {
                    Transform::Text
                };
                if !self.positional(&what, pos, &args.positional, &[ArgKind::List]) {
                    return None;
                }
                TestKind::Body {
                    matcher: matcher?,
                    transform,
                    keys: self.strings(args.positional.pop()?)?,
                }
            }
            "hasflag" => {
                if !self.needs(bit::IMAP4FLAGS, pos, &what) {
                    return None;
                }
                let mut args = self.args(&what, raw.args, &[COMPARATOR, MATCH_TYPE])?;
                let matcher = self.matcher(&mut args);
                let kinds: &[ArgKind] = if args.positional.len() == 2 {
                    &[ArgKind::List, ArgKind::List]
                } else {
                    &[ArgKind::List]
                };
                if !self.positional(&what, pos, &args.positional, kinds) {
                    return None;
                }
                let keys = self.strings(args.positional.pop()?)?;
                let variables = match args.positional.pop() {
                    Some(arg) => {
                        if !self.needs(bit::VARIABLES, arg.pos(), "a variable list") {
                            return None;
                        }
                        let names = self.strings(arg)?;
                        for n in &names {
                            let value = self.constant(n, "a variable name")?;
                            if !is_identifier(value) {
                                self.error(
                                    n.pos,
                                    Code::BadArgument,
                                    format!("\"{value}\" is not a variable name"),
                                );
                                return None;
                            }
                        }
                        Some(names)
                    }
                    None => None,
                };
                TestKind::HasFlag {
                    matcher: matcher?,
                    variables,
                    keys,
                }
            }
            "string" => {
                if !self.needs(bit::VARIABLES, pos, &what) {
                    return None;
                }
                let mut args = self.args(&what, raw.args, &[COMPARATOR, MATCH_TYPE])?;
                let matcher = self.matcher(&mut args);
                if !self.positional(
                    &what,
                    pos,
                    &args.positional,
                    &[ArgKind::List, ArgKind::List],
                ) {
                    return None;
                }
                let keys = self.strings(args.positional.pop()?)?;
                let sources = self.strings(args.positional.pop()?)?;
                TestKind::String {
                    matcher: matcher?,
                    sources,
                    keys,
                }
            }
            "date" => {
                if !self.needs(bit::DATE, pos, &what) {
                    return None;
                }
                let mut args =
                    self.args(&what, raw.args, &[COMPARATOR, MATCH_TYPE, INDEX, ZONE])?;
                let matcher = self.matcher(&mut args);
                let index = self.index(&args);
                let zone = self.zone(&mut args);
                if !self.positional(
                    &what,
                    pos,
                    &args.positional,
                    &[ArgKind::Str, ArgKind::Str, ArgKind::List],
                ) {
                    return None;
                }
                let keys = self.strings(args.positional.pop()?)?;
                let part = self.single(args.positional.pop()?)?;
                let header = self.single(args.positional.pop()?)?;
                if !self.date_part(&part) {
                    return None;
                }
                TestKind::Date {
                    matcher: matcher?,
                    index: index?,
                    zone: zone?,
                    header,
                    part,
                    keys,
                }
            }
            "currentdate" => {
                if !self.needs(bit::DATE, pos, &what) {
                    return None;
                }
                let mut args =
                    self.args(&what, raw.args, &[COMPARATOR, MATCH_TYPE, CURRENT_ZONE])?;
                let matcher = self.matcher(&mut args);
                let zone = self.zone(&mut args);
                if !self.positional(&what, pos, &args.positional, &[ArgKind::Str, ArgKind::List]) {
                    return None;
                }
                let keys = self.strings(args.positional.pop()?)?;
                let part = self.single(args.positional.pop()?)?;
                if !self.date_part(&part) {
                    return None;
                }
                TestKind::CurrentDate {
                    matcher: matcher?,
                    zone: zone?,
                    part,
                    keys,
                }
            }
            "mailboxexists" | "mailboxidexists" => {
                let ext = if name == "mailboxexists" {
                    bit::MAILBOX
                } else {
                    bit::MAILBOXID
                };
                if !self.needs(ext, pos, &what) {
                    return None;
                }
                let mut args = self.args(&what, raw.args, &[])?;
                if !self.positional(&what, pos, &args.positional, &[ArgKind::List]) {
                    return None;
                }
                let names = self.strings(args.positional.pop()?)?;
                if name == "mailboxexists" {
                    TestKind::MailboxExists(names)
                } else {
                    TestKind::MailboxIdExists(names)
                }
            }
            "specialuse_exists" => {
                if !self.needs(bit::SPECIAL_USE, pos, &what) {
                    return None;
                }
                let mut args = self.args(&what, raw.args, &[])?;
                let kinds: &[ArgKind] = if args.positional.len() == 2 {
                    &[ArgKind::Str, ArgKind::List]
                } else {
                    &[ArgKind::List]
                };
                if !self.positional(&what, pos, &args.positional, kinds) {
                    return None;
                }
                let attributes = self.strings(args.positional.pop()?)?;
                for a in &attributes {
                    if let Some(value) = a.constant()
                        && !valid_special_use(value)
                    {
                        self.error(
                            a.pos,
                            Code::BadArgument,
                            format!("\"{value}\" is not a special-use attribute"),
                        );
                        return None;
                    }
                }
                let mailbox = match args.positional.pop() {
                    Some(arg) => Some(self.single(arg)?),
                    None => None,
                };
                TestKind::SpecialUseExists {
                    mailbox,
                    attributes,
                }
            }
            "spamtest" => {
                if !self.needs(bit::SPAMTEST, pos, &what) {
                    return None;
                }
                let mut args = self.args(&what, raw.args, &[COMPARATOR, MATCH_TYPE])?;
                let matcher = self.matcher(&mut args);
                if !self.positional(&what, pos, &args.positional, &[ArgKind::Str]) {
                    return None;
                }
                TestKind::SpamTest {
                    matcher: matcher?,
                    value: self.single(args.positional.pop()?)?,
                }
            }
            "hasattachment" => {
                if !self.needs(bit::ATTACHMENT, pos, &what) {
                    return None;
                }
                if let Some(a) = raw.args.first() {
                    self.error(
                        a.pos(),
                        Code::BadArgument,
                        format!("{what} takes no arguments"),
                    );
                    return None;
                }
                TestKind::HasAttachment
            }
            _ => {
                let message = if is_command_name(&name) {
                    format!("unknown test \"{name}\" (\"{name}\" is a command, not a test)")
                } else {
                    format!("unknown test \"{name}\"")
                };
                self.error(pos, Code::UnknownTest, message);
                return None;
            }
        };
        Some(Test { pos, kind })
    }
}

fn is_test_name(name: &str) -> bool {
    matches!(
        name,
        "true"
            | "false"
            | "not"
            | "allof"
            | "anyof"
            | "exists"
            | "size"
            | "header"
            | "address"
            | "envelope"
            | "body"
            | "hasflag"
            | "string"
            | "date"
            | "currentdate"
            | "mailboxexists"
            | "mailboxidexists"
            | "specialuse_exists"
            | "spamtest"
            | "hasattachment"
    )
}

fn is_command_name(name: &str) -> bool {
    matches!(
        name,
        "require"
            | "if"
            | "elsif"
            | "else"
            | "stop"
            | "keep"
            | "discard"
            | "redirect"
            | "fileinto"
            | "reject"
            | "ereject"
            | "vacation"
            | "setflag"
            | "addflag"
            | "removeflag"
            | "set"
    )
}

/// A name `fileinto` can use: not empty, no control characters, no empty
/// path component (`/` separates levels).
pub(crate) fn valid_mailbox_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 1024
        && !name.chars().any(char::is_control)
        && name.split('/').all(|part| !part.is_empty())
}

/// `use-attr` of RFC 6154 §6: a backslash and an atom.
pub(crate) fn valid_special_use(attr: &str) -> bool {
    attr.strip_prefix('\\').is_some_and(|atom| {
        !atom.is_empty()
            && atom
                .bytes()
                .all(|b| b > 0x20 && b < 0x7f && !b"(){%*\"\\]".contains(&b))
    })
}
