//! The interpreter. It has no side effects: it computes the list of
//! actions, and a runtime error discards all of them (docs/sieve.md 3.1).

use std::collections::HashMap;

use sha2::{Digest, Sha256};

use crate::address::{envelope_address, sieve_address};
use crate::ast::*;
use crate::check::{
    DEFAULT_DAYS, MAX_DAYS, MAX_SECONDS, MIN_DAYS, MIN_SECONDS, valid_mailbox_name,
    valid_special_use,
};
use crate::compare::{Comparator, Exhausted, MatchType, wildcard};
use crate::date::{DatePart, Moment, parse_header_date, parse_zone};
use crate::diag::{Pos, RuntimeCode, RuntimeError};
use crate::extensions::bit;
use crate::strings::Part;
use crate::{Action, BODY_CAP, BodyTransform, Compiled, Context, Outcome, VacationAction, flags};

/// Bytes compared (or wildcard steps times four) that cost one more step
/// on top of the step for the comparison itself.
const WORK_PER_STEP: u64 = 16 * 1024;
/// A variable holds at most this many bytes (RFC 5229 §6 allows cutting).
const MAX_VARIABLE: usize = 4096;
/// An expanded string is cut at this many bytes.
const MAX_EXPANDED: usize = 65_536;
/// Distinct `fileinto` targets per message (docs/sieve.md 2.5).
const MAX_FILEINTO: usize = 16;

type Res<T> = Result<T, RuntimeError>;

enum Flow {
    Continue,
    Stop,
}

struct Interp<'a> {
    ctx: &'a Context<'a>,
    required: u32,
    steps: u64,
    work: u64,
    vars: HashMap<String, String>,
    match_vars: Vec<String>,
    flags: Vec<String>,
    actions: Vec<Action>,
    keep_cancelled: bool,
}

pub(crate) fn run(script: &Compiled, ctx: &Context<'_>) -> Outcome {
    let mut it = Interp {
        ctx,
        required: script.required,
        steps: 0,
        work: 0,
        vars: HashMap::new(),
        match_vars: Vec::new(),
        flags: Vec::new(),
        actions: Vec::new(),
        keep_cancelled: false,
    };
    match it.block(&script.commands) {
        Ok(_) => Outcome {
            implicit_keep: (!it.keep_cancelled).then(|| it.flags.clone()),
            actions: it.actions,
            error: None,
            steps: it.steps,
        },
        Err(error) => Outcome {
            actions: Vec::new(),
            implicit_keep: Some(Vec::new()),
            error: Some(error),
            steps: it.steps,
        },
    }
}

fn truncate(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut at = max;
        while !s.is_char_boundary(at) {
            at -= 1;
        }
        s.truncate(at);
    }
    s
}

fn cap_str(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut at = max;
    while !s.is_char_boundary(at) {
        at -= 1;
    }
    &s[..at]
}

/// A header field name as RFC 5322 §3.6.8 allows; others never match.
fn valid_field_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| (33..=126).contains(&b) && b != b':')
}

fn pick<T>(mut items: Vec<T>, index: Option<Index>) -> Vec<T> {
    let Some(Index { n, last }) = index else {
        return items;
    };
    let len = items.len() as u64;
    if n == 0 || n > len {
        return Vec::new();
    }
    let i = if last { len - n } else { n - 1 };
    vec![items.swap_remove(i as usize)]
}

fn address_part(local: &str, domain: &str, part: AddressPart) -> Option<String> {
    match part {
        AddressPart::All if domain.is_empty() => Some(local.to_owned()),
        AddressPart::All => Some(format!("{local}@{domain}")),
        AddressPart::LocalPart => Some(local.to_owned()),
        AddressPart::Domain => (!domain.is_empty()).then(|| domain.to_owned()),
        AddressPart::User => Some(local.split_once('+').map_or(local, |(u, _)| u).to_owned()),
        AddressPart::Detail => local.split_once('+').map(|(_, d)| d.to_owned()),
    }
}

fn hash_field(h: &mut Sha256, tag: u8, value: Option<&[u8]>) {
    h.update([tag]);
    match value {
        None => h.update([0]),
        Some(v) => {
            h.update([1]);
            h.update((v.len() as u64).to_be_bytes());
            h.update(v);
        }
    }
}

fn spam_string(spam: Option<&crate::Spam>) -> String {
    let Some(spam) = spam else {
        return "0".to_owned();
    };
    let number = spam.value.to_string();
    let text = spam.text.trim();
    if text.is_empty() {
        number
    } else if text == number
        || text
            .strip_prefix(&number)
            .is_some_and(|r| r.starts_with(' '))
    {
        text.to_owned()
    } else {
        format!("{number} {text}")
    }
}

fn apply_modifier(m: Modifier, s: String) -> String {
    fn first(s: String, f: fn(&u8) -> u8) -> String {
        let mut bytes = s.into_bytes();
        if let Some(b) = bytes.first_mut() {
            *b = f(b);
        }
        String::from_utf8(bytes).unwrap_or_default()
    }
    match m {
        Modifier::Lower => s.to_ascii_lowercase(),
        Modifier::Upper => s.to_ascii_uppercase(),
        Modifier::LowerFirst => first(s, u8::to_ascii_lowercase),
        Modifier::UpperFirst => first(s, u8::to_ascii_uppercase),
        Modifier::QuoteWildcard => {
            let mut out = String::with_capacity(s.len());
            for c in s.chars() {
                if matches!(c, '*' | '?' | '\\') {
                    out.push('\\');
                }
                out.push(c);
            }
            out
        }
        Modifier::Length => s.chars().count().to_string(),
    }
}

impl Interp<'_> {
    fn has(&self, ext: u32) -> bool {
        self.required & ext == ext
    }

    fn budget_error(&self, pos: Pos) -> RuntimeError {
        RuntimeError::new(
            pos,
            RuntimeCode::Budget,
            format!(
                "the script did too much work (more than {} steps)",
                self.ctx.max_steps
            ),
        )
    }

    fn step(&mut self, pos: Pos) -> Res<()> {
        if self.steps >= self.ctx.max_steps {
            return Err(self.budget_error(pos));
        }
        self.steps += 1;
        Ok(())
    }

    fn charge(&mut self, pos: Pos, work: u64) -> Res<()> {
        self.work += work;
        while self.work >= WORK_PER_STEP {
            self.work -= WORK_PER_STEP;
            self.step(pos)?;
        }
        Ok(())
    }

    // --- strings ----------------------------------------------------------

    fn expand(&mut self, s: &Str) -> Res<String> {
        let Some(parts) = &s.parts else {
            return Ok(s.raw.clone());
        };
        let mut out = String::new();
        for part in parts {
            match part {
                Part::Lit(text) => out.push_str(text),
                Part::Var(name) => {
                    self.step(s.pos)?;
                    out.push_str(self.vars.get(name).map_or("", String::as_str));
                }
                Part::Match(n) => {
                    self.step(s.pos)?;
                    out.push_str(self.match_vars.get(*n).map_or("", String::as_str));
                }
            }
            if out.len() > MAX_EXPANDED {
                return Ok(truncate(out, MAX_EXPANDED));
            }
        }
        Ok(out)
    }

    fn expand_all(&mut self, list: &[Str]) -> Res<Vec<String>> {
        list.iter().map(|s| self.expand(s)).collect()
    }

    // --- commands ---------------------------------------------------------

    fn block(&mut self, commands: &[Command]) -> Res<Flow> {
        for cmd in commands {
            if let Flow::Stop = self.command(cmd)? {
                return Ok(Flow::Stop);
            }
        }
        Ok(Flow::Continue)
    }

    fn command(&mut self, cmd: &Command) -> Res<Flow> {
        let pos = cmd.pos;
        self.step(pos)?;
        match &cmd.kind {
            CommandKind::If {
                branches,
                otherwise,
            } => {
                for (test, body) in branches {
                    if self.test(test)? {
                        return self.block(body);
                    }
                }
                if let Some(body) = otherwise {
                    return self.block(body);
                }
            }
            CommandKind::Stop => return Ok(Flow::Stop),
            CommandKind::Keep { flags } => {
                let flags = self.flag_arg(flags.as_deref())?;
                self.add(pos, Action::Keep { flags })?;
                self.keep_cancelled = true;
            }
            CommandKind::Discard => {
                self.add(pos, Action::Discard)?;
                self.keep_cancelled = true;
            }
            CommandKind::Redirect { address, copy } => {
                let value = self.expand(address)?;
                let Some(address) = sieve_address(&value) else {
                    return Err(RuntimeError::new(
                        pos,
                        RuntimeCode::BadAddress,
                        format!("\"{}\" is not a valid address", cap_str(&value, 200)),
                    ));
                };
                self.add(
                    pos,
                    Action::Redirect {
                        address,
                        copy: *copy,
                    },
                )?;
                if !copy {
                    self.keep_cancelled = true;
                }
            }
            CommandKind::FileInto {
                mailbox,
                copy,
                flags,
                create,
                mailbox_id,
                special_use,
            } => {
                let name = self.expand(mailbox)?;
                if !valid_mailbox_name(&name) {
                    return Err(RuntimeError::new(
                        pos,
                        RuntimeCode::BadMailboxName,
                        format!("\"{}\" is not a valid mailbox name", cap_str(&name, 200)),
                    ));
                }
                let mailbox_id = match mailbox_id {
                    Some(s) => Some(self.expand(s)?),
                    None => None,
                };
                let special_use = match special_use {
                    Some(s) => {
                        let attr = self.expand(s)?;
                        if !valid_special_use(&attr) {
                            return Err(RuntimeError::new(
                                pos,
                                RuntimeCode::BadMailboxName,
                                format!(
                                    "\"{}\" is not a special-use attribute",
                                    cap_str(&attr, 200)
                                ),
                            ));
                        }
                        Some(attr)
                    }
                    None => None,
                };
                let flags = self.flag_arg(flags.as_deref())?;
                self.add(
                    pos,
                    Action::FileInto {
                        mailbox: name,
                        mailbox_id,
                        special_use,
                        create: *create,
                        copy: *copy,
                        flags,
                    },
                )?;
                if !copy {
                    self.keep_cancelled = true;
                }
            }
            CommandKind::Reject { reason, extended } => {
                let reason = self.expand(reason)?;
                self.add(
                    pos,
                    Action::Reject {
                        reason,
                        extended: *extended,
                    },
                )?;
                self.keep_cancelled = true;
            }
            CommandKind::Vacation(v) => {
                let action = self.vacation(pos, v)?;
                self.add(pos, Action::Vacation(action))?;
            }
            CommandKind::Flag {
                op,
                variable,
                flags: list,
            } => {
                let values = self.expand_all(list)?;
                let new = flags::parse_list(values.iter().map(String::as_str));
                let mut set = match variable {
                    Some(name) => {
                        let name = name.raw.to_ascii_lowercase();
                        flags::parse_list(self.vars.get(&name).map(String::as_str))
                    }
                    None => std::mem::take(&mut self.flags),
                };
                match op {
                    FlagOp::Set => set = new,
                    FlagOp::Add => flags::add(&mut set, new),
                    FlagOp::Remove => flags::remove(&mut set, &new),
                }
                match variable {
                    Some(name) => {
                        let value = truncate(flags::join(&set), MAX_VARIABLE);
                        self.vars.insert(name.raw.to_ascii_lowercase(), value);
                    }
                    None => self.flags = set,
                }
            }
            CommandKind::Set {
                name,
                modifiers,
                value,
            } => {
                let mut value = self.expand(value)?;
                for m in modifiers {
                    value = apply_modifier(*m, value);
                }
                self.vars
                    .insert(name.clone(), truncate(value, MAX_VARIABLE));
            }
        }
        Ok(Flow::Continue)
    }

    /// `:flags`, or the internal variable when it is absent.
    fn flag_arg(&mut self, list: Option<&[Str]>) -> Res<Vec<String>> {
        match list {
            Some(list) => {
                let values = self.expand_all(list)?;
                Ok(flags::parse_list(values.iter().map(String::as_str)))
            }
            None => Ok(self.flags.clone()),
        }
    }

    fn vacation(&mut self, pos: Pos, v: &Vacation) -> Res<VacationAction> {
        let interval_seconds = match v.seconds {
            Some(s) => s.clamp(MIN_SECONDS, MAX_SECONDS),
            None => v.days.unwrap_or(DEFAULT_DAYS).clamp(MIN_DAYS, MAX_DAYS) * 86_400,
        };
        let subject = match &v.subject {
            Some(s) => Some(self.expand(s)?),
            None => None,
        };
        let from = match &v.from {
            Some(s) => {
                let value = self.expand(s)?;
                match sieve_address(&value) {
                    Some(a) => Some(a),
                    None => {
                        return Err(RuntimeError::new(
                            pos,
                            RuntimeCode::BadAddress,
                            format!(
                                "\":from\" \"{}\" is not a valid address",
                                cap_str(&value, 200)
                            ),
                        ));
                    }
                }
            }
            None => None,
        };
        let mut addresses = Vec::new();
        for a in &v.addresses {
            let value = self.expand(a)?;
            addresses.push(sieve_address(&value).unwrap_or_else(|| value.trim().to_owned()));
        }
        let reason = self.expand(&v.reason)?;
        let mut h = Sha256::new();
        match &v.handle {
            Some(handle) => {
                let handle = self.expand(handle)?;
                hash_field(&mut h, b'h', Some(handle.as_bytes()));
            }
            None => {
                hash_field(&mut h, b's', v.subject.as_ref().map(|s| s.raw.as_bytes()));
                hash_field(&mut h, b'f', v.from.as_ref().map(|s| s.raw.as_bytes()));
                hash_field(&mut h, b'm', Some(if v.mime { b"1" } else { b"0" }));
                hash_field(&mut h, b'r', Some(v.reason.raw.as_bytes()));
            }
        }
        Ok(VacationAction {
            interval_seconds,
            subject,
            from,
            addresses,
            mime: v.mime,
            reason,
            identity: h.finalize().into(),
        })
    }

    fn incompatible(pos: Pos, message: &str) -> RuntimeError {
        RuntimeError::new(pos, RuntimeCode::IncompatibleActions, message)
    }

    /// Adds an action, merging duplicates and enforcing the
    /// compatibility rules and limits of docs/sieve.md 3.1.
    fn add(&mut self, pos: Pos, action: Action) -> Res<()> {
        let has_reject = self
            .actions
            .iter()
            .any(|a| matches!(a, Action::Reject { .. }));
        match &action {
            Action::Reject { .. } => {
                if has_reject {
                    return Err(Self::incompatible(
                        pos,
                        "only one reject or ereject can run",
                    ));
                }
                if self
                    .actions
                    .iter()
                    .any(|a| matches!(a, Action::Vacation(_)))
                {
                    return Err(Self::incompatible(
                        pos,
                        "reject cannot be combined with vacation",
                    ));
                }
                if self.actions.iter().any(|a| {
                    matches!(
                        a,
                        Action::Keep { .. } | Action::FileInto { .. } | Action::Redirect { .. }
                    )
                }) {
                    return Err(Self::incompatible(
                        pos,
                        "reject cannot be combined with keep, fileinto or redirect",
                    ));
                }
            }
            Action::Vacation(_) => {
                if self
                    .actions
                    .iter()
                    .any(|a| matches!(a, Action::Vacation(_)))
                {
                    return Err(RuntimeError::new(
                        pos,
                        RuntimeCode::DuplicateVacation,
                        "vacation can run only once",
                    ));
                }
                if has_reject {
                    return Err(Self::incompatible(
                        pos,
                        "vacation cannot be combined with reject",
                    ));
                }
            }
            Action::Keep { .. } | Action::FileInto { .. } | Action::Redirect { .. } => {
                if has_reject {
                    return Err(Self::incompatible(
                        pos,
                        "keep, fileinto and redirect cannot be combined with reject",
                    ));
                }
            }
            Action::Discard => {}
        }
        let mut fileintos = 0;
        for existing in &mut self.actions {
            match (existing, &action) {
                (Action::Keep { flags }, Action::Keep { flags: new }) => {
                    flags.clone_from(new);
                    return Ok(());
                }
                (
                    Action::FileInto {
                        mailbox,
                        mailbox_id,
                        special_use,
                        create,
                        copy,
                        flags,
                    },
                    Action::FileInto {
                        mailbox: m,
                        mailbox_id: id,
                        special_use: su,
                        create: c,
                        copy: cp,
                        flags: f,
                    },
                ) => {
                    if mailbox == m && mailbox_id == id && special_use == su {
                        flags.clone_from(f);
                        *create |= *c;
                        *copy &= *cp;
                        return Ok(());
                    }
                    fileintos += 1;
                }
                (
                    Action::Redirect { address, copy },
                    Action::Redirect {
                        address: a,
                        copy: c,
                    },
                ) => {
                    if address.eq_ignore_ascii_case(a) {
                        *copy &= *c;
                        return Ok(());
                    }
                }
                (Action::Discard, Action::Discard) => return Ok(()),
                _ => {}
            }
        }
        if matches!(action, Action::FileInto { .. }) && fileintos >= MAX_FILEINTO {
            return Err(RuntimeError::new(
                pos,
                RuntimeCode::TooManyActions,
                format!("fileinto can file a message into at most {MAX_FILEINTO} mailboxes"),
            ));
        }
        if self.actions.len() >= self.ctx.max_actions as usize {
            return Err(RuntimeError::new(
                pos,
                RuntimeCode::TooManyActions,
                format!(
                    "the script asked for more than {} actions",
                    self.ctx.max_actions
                ),
            ));
        }
        self.actions.push(action);
        Ok(())
    }

    // --- tests ------------------------------------------------------------

    fn test(&mut self, t: &Test) -> Res<bool> {
        let pos = t.pos;
        self.step(pos)?;
        match &t.kind {
            TestKind::True => Ok(true),
            TestKind::False => Ok(false),
            TestKind::Not(inner) => Ok(!self.test(inner)?),
            TestKind::AllOf(tests) => {
                for t in tests {
                    if !self.test(t)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            TestKind::AnyOf(tests) => {
                for t in tests {
                    if self.test(t)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            TestKind::Exists(names) => {
                for name in self.expand_all(names)? {
                    if !valid_field_name(&name) || self.ctx.message.header(&name).is_empty() {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            TestKind::Size { over, limit } => {
                let size = self.ctx.message.size();
                Ok(if *over { size > *limit } else { size < *limit })
            }
            TestKind::Header {
                matcher,
                index,
                names,
                keys,
            } => {
                let mut values = Vec::new();
                for name in self.expand_all(names)? {
                    if valid_field_name(&name) {
                        values.extend(
                            self.ctx
                                .message
                                .header(&name)
                                .into_iter()
                                .map(|v| v.trim().to_owned()),
                        );
                    }
                }
                let values = pick(values, *index);
                let keys = self.expand_all(keys)?;
                self.matches(pos, *matcher, &values, None, &keys, true)
            }
            TestKind::Address {
                matcher,
                part,
                index,
                headers,
                keys,
            } => {
                let mut fields = Vec::new();
                for name in self.expand_all(headers)? {
                    if !valid_field_name(&name) {
                        continue;
                    }
                    if index.is_some() {
                        fields.extend(self.ctx.message.addresses_by_field(&name));
                    } else {
                        fields.push(self.ctx.message.addresses(&name));
                    }
                }
                let addresses: Vec<_> = pick(fields, *index).into_iter().flatten().collect();
                let count = addresses.len();
                let values: Vec<String> = addresses
                    .iter()
                    .filter_map(|a| address_part(&a.local, &a.domain, *part))
                    .collect();
                let keys = self.expand_all(keys)?;
                self.matches(pos, *matcher, &values, Some(count), &keys, true)
            }
            TestKind::Envelope {
                matcher,
                part,
                parts,
                keys,
            } => {
                let Some(envelope) = self.ctx.envelope else {
                    return Ok(false);
                };
                let mut values = Vec::new();
                let mut count = 0;
                for p in self.expand_all(parts)? {
                    let raw = match p.to_ascii_lowercase().as_str() {
                        "from" => envelope.from,
                        "to" => envelope.to,
                        _ => continue,
                    };
                    match envelope_address(raw) {
                        // The null reverse-path is "" whatever the part.
                        None => values.push(String::new()),
                        Some((local, domain)) => {
                            count += 1;
                            if let Some(v) = address_part(&local, &domain, *part) {
                                values.push(v);
                            }
                        }
                    }
                }
                let keys = self.expand_all(keys)?;
                self.matches(pos, *matcher, &values, Some(count), &keys, true)
            }
            TestKind::Body {
                matcher,
                transform,
                keys,
            } => {
                let (transform, types) = match transform {
                    Transform::Raw => (BodyTransform::Raw, Vec::new()),
                    Transform::Text => (BodyTransform::Text, Vec::new()),
                    Transform::Content(types) => (BodyTransform::Content, self.expand_all(types)?),
                };
                let values: Vec<String> = self
                    .ctx
                    .message
                    .body(transform, &types, BODY_CAP)
                    .into_iter()
                    .map(|v| truncate(v, BODY_CAP))
                    .collect();
                let keys = self.expand_all(keys)?;
                // RFC 5173 §6: body never sets match variables.
                self.matches(pos, *matcher, &values, None, &keys, false)
            }
            TestKind::HasFlag {
                matcher,
                variables,
                keys,
            } => {
                let values = match variables {
                    Some(names) => {
                        let mut values = Vec::new();
                        for n in names {
                            let name = n.raw.to_ascii_lowercase();
                            values.extend(flags::parse_list(
                                self.vars.get(&name).map(String::as_str),
                            ));
                        }
                        values
                    }
                    None => self.flags.clone(),
                };
                let keys: Vec<String> = self
                    .expand_all(keys)?
                    .iter()
                    .flat_map(|k| {
                        k.split([' ', '\t'])
                            .filter(|w| !w.is_empty())
                            .map(str::to_owned)
                            .collect::<Vec<_>>()
                    })
                    .collect();
                self.matches(pos, *matcher, &values, None, &keys, true)
            }
            TestKind::String {
                matcher,
                sources,
                keys,
            } => {
                let values = self.expand_all(sources)?;
                let count = values.iter().filter(|v| !v.is_empty()).count();
                let keys = self.expand_all(keys)?;
                self.matches(pos, *matcher, &values, Some(count), &keys, true)
            }
            TestKind::Date {
                matcher,
                index,
                zone,
                header,
                part,
                keys,
            } => {
                let name = self.expand(header)?;
                let part = self.expand(part)?;
                let Some(part) = DatePart::from_name(&part) else {
                    return Ok(false);
                };
                let fields = if valid_field_name(&name) {
                    self.ctx.message.header(&name)
                } else {
                    Vec::new()
                };
                let field = match index {
                    Some(_) => pick(fields, *index).pop(),
                    None => fields.into_iter().next(),
                };
                let values = match field.as_deref().and_then(parse_header_date) {
                    Some(moment) => match self.shift(moment, zone)? {
                        Some(moment) => vec![crate::date::part(moment, part)],
                        None => return Ok(false),
                    },
                    None => Vec::new(),
                };
                let keys = self.expand_all(keys)?;
                self.matches(pos, *matcher, &values, None, &keys, true)
            }
            TestKind::CurrentDate {
                matcher,
                zone,
                part,
                keys,
            } => {
                let part = self.expand(part)?;
                let Some(part) = DatePart::from_name(&part) else {
                    return Ok(false);
                };
                let now = Moment {
                    seconds: self.ctx.now.as_second(),
                    offset: 0,
                };
                let Some(moment) = self.shift(now, zone)? else {
                    return Ok(false);
                };
                let values = vec![crate::date::part(moment, part)];
                let keys = self.expand_all(keys)?;
                self.matches(pos, *matcher, &values, None, &keys, true)
            }
            TestKind::MailboxExists(names) => {
                for name in self.expand_all(names)? {
                    if !self.ctx.mailboxes.exists(&name) {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            TestKind::MailboxIdExists(ids) => {
                for id in self.expand_all(ids)? {
                    if !self.ctx.mailboxes.id_exists(&id) {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            TestKind::SpecialUseExists {
                mailbox,
                attributes,
            } => {
                let mailbox = match mailbox {
                    Some(m) => Some(self.expand(m)?),
                    None => None,
                };
                let attributes = self.expand_all(attributes)?;
                if !attributes.iter().all(|a| valid_special_use(a)) {
                    return Ok(false);
                }
                Ok(self
                    .ctx
                    .mailboxes
                    .special_use_exists(mailbox.as_deref(), &attributes))
            }
            TestKind::SpamTest { matcher, value } => {
                let spam = self.ctx.spam.as_ref();
                let count = usize::from(spam.is_some_and(|s| s.value > 0));
                let values = vec![spam_string(spam)];
                let keys = vec![self.expand(value)?];
                self.matches(pos, *matcher, &values, Some(count), &keys, true)
            }
            TestKind::HasAttachment => Ok(self.ctx.message.has_attachment()),
        }
    }

    /// The moment in the zone a date test asks for. None when a zone
    /// given through a variable is not valid.
    fn shift(&mut self, moment: Moment, zone: &Zone) -> Res<Option<Moment>> {
        Ok(match zone {
            Zone::Original => Some(moment),
            Zone::Local => {
                let offset = jiff::Timestamp::from_second(moment.seconds)
                    .map(|ts| self.ctx.zone.to_offset(ts).seconds())
                    .unwrap_or(0);
                Some(Moment { offset, ..moment })
            }
            Zone::Fixed(z) => {
                let z = self.expand(z)?;
                parse_zone(&z).map(|offset| Moment { offset, ..moment })
            }
        })
    }

    /// Compares values with keys. `count` overrides the number of values
    /// for `:count`. A successful `:matches` sets the match variables when
    /// `set_vars` and the script uses variables.
    fn matches(
        &mut self,
        pos: Pos,
        matcher: Matcher,
        values: &[String],
        count: Option<usize>,
        keys: &[String],
        set_vars: bool,
    ) -> Res<bool> {
        let c = matcher.comparator;
        if let MatchType::Count(rel) = matcher.kind {
            let count = count.unwrap_or(values.len()).to_string();
            for key in keys {
                self.step(pos)?;
                if rel.holds(c.order(&count, key)) {
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        for value in values {
            for key in keys {
                self.step(pos)?;
                self.charge(pos, value.len() as u64)?;
                let hit = match matcher.kind {
                    MatchType::Is => c.equals(value, key),
                    MatchType::Contains => c.contains(value, key),
                    MatchType::Value(rel) => rel.holds(c.order(value, key)),
                    MatchType::Count(_) => unreachable!("handled above"),
                    MatchType::Matches => match self.glob(pos, c, value, key)? {
                        Some(vars) => {
                            if set_vars && self.has(bit::VARIABLES) {
                                self.match_vars = vars;
                            }
                            true
                        }
                        None => false,
                    },
                };
                if hit {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn glob(
        &mut self,
        pos: Pos,
        c: Comparator,
        value: &str,
        pattern: &str,
    ) -> Res<Option<Vec<String>>> {
        let remaining = (self.ctx.max_steps - self.steps).saturating_mul(WORK_PER_STEP) / 4;
        let mut work = 0;
        let result = wildcard(c, value, pattern, &mut work, remaining);
        match result {
            Ok(vars) => {
                self.charge(pos, work * 4)?;
                Ok(vars)
            }
            Err(Exhausted) => {
                self.steps = self.ctx.max_steps;
                Err(self.budget_error(pos))
            }
        }
    }
}
