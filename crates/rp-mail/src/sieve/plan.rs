//! Planning one recipient's delivery (docs/sieve.md 3.3 to 3.8): what the
//! filter and out of office will do, computed with reads only, before
//! anything is written.

use super::message::{
    MailboxView, MessageView, by_path, by_role, parse_mailbox_id, role_of_attribute,
};
use super::{FilterPolicy, RedirectPolicy, ScriptId, lift};
use crate::keyword;
use crate::{Account, Mail, Result, unix_now};
use rp_core::{MailboxId, Seq, flags, normalize_address};
use rp_sieve::{Action, Outcome, RuntimeCode, RuntimeError, VacationAction};
use rp_store::sieve::{SieveDeliveryContext, VacationRecord};
use rp_store::{Delivered, KeywordSet, Mailbox};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Steps per run and actions per run (docs/sieve.md 2.5).
pub(crate) const MAX_STEPS: u64 = 100_000;
pub(crate) const MAX_ACTIONS: u32 = 64;
/// Distinct `fileinto` targets per message.
const MAX_TARGETS: usize = 16;
/// Mailboxes `:create` makes per message, and the account size past which
/// it makes none.
const MAX_CREATES: usize = 4;
const MAX_MAILBOXES_FOR_CREATE: usize = 1000;
/// `Delivered-To` fields on a message we redirect before it is a loop.
const MAX_DELIVERED_TO: usize = 10;
/// Automatic replies per account per day.
pub(crate) const MAX_REPLIES_PER_DAY: u32 = 1000;
/// Most characters of a reject reason in an SMTP reply.
const MAX_REJECT_REASON: usize = 200;
/// User keywords a filter may set on one message.
const MAX_FILTER_KEYWORDS: usize = 30;

/// Where a delivery comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InboundSource {
    /// Inbound SMTP, port 25.
    Smtp,
    /// Local submission, through the outbound queue.
    Local,
    /// A delivery status notification to a local sender.
    Dsn,
}

impl InboundSource {
    /// How the quota meets this delivery (docs/quota.md 3). Inbound SMTP
    /// was accepted at RCPT and a DSN cannot wait, so both may pass the
    /// limit; local mail waits in the queue for room.
    pub fn quota_check(self) -> rp_store::QuotaCheck {
        match self {
            Self::Local => rp_store::QuotaCheck::Enforce,
            Self::Smtp | Self::Dsn => rp_store::QuotaCheck::Exempt,
        }
    }
}

/// The spam filter's verdict, as filters see it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpamVerdict {
    pub junk: bool,
    /// RFC 5235, 1 to 10 (docs/sieve.md 3.4).
    pub spamtest: u8,
    pub spamtest_text: String,
    /// SPF passed for the envelope domain or DMARC passed.
    pub sender_verified: bool,
}

/// One delivery, as the caller knows it.
#[derive(Clone, Debug)]
pub struct Inbound<'a> {
    /// With our trace header fields already in front.
    pub raw: Arc<Vec<u8>>,
    /// "" for a bounce.
    pub envelope_from: &'a str,
    /// The address this account was named by, lowercase.
    pub rcpt: &'a str,
    pub source: InboundSource,
    /// None: the filter did not run.
    pub verdict: Option<&'a SpamVerdict>,
    /// The outbound trace (queue id) to add filter events to. Inbound SMTP
    /// leaves it out and passes the outcome's trace to `trace_inbound`.
    pub trace: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetMailbox {
    Id(MailboxId),
    /// A full path `:create` makes (with its parents) at execution.
    Create(String),
}

/// One stored copy: the mailboxes of one email share its keywords.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub mailbox: TargetMailbox,
    pub keywords: KeywordSet,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reject {
    pub reason: String,
    /// `ereject`.
    pub extended: bool,
}

impl Reject {
    /// The reason as it may appear in an SMTP reply: one line, at most 200
    /// characters, ASCII (RFC 5429 §2.1.1; we offer no UTF-8 replies).
    pub fn smtp_text(&self) -> String {
        let line: String = self
            .reason
            .chars()
            .map(|c| {
                if c == '\r' || c == '\n' || c == '\t' {
                    ' '
                } else {
                    c
                }
            })
            .filter(|c| !c.is_control())
            .collect();
        let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
        if line.is_empty() || !line.is_ascii() {
            return "message refused by the recipient's filter".to_owned();
        }
        line.chars().take(MAX_REJECT_REASON).collect()
    }
}

/// A trace note (docs/sieve.md 3.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    MissingMailbox,
    CreateLimit,
    JunkKept,
    RedirectPolicy,
    RedirectLimit,
    /// The redirect's copy carries what its recipient's attachment policy
    /// refuses (docs/attachments.md rule 6): kept instead.
    RedirectAttachment,
    RedirectDailyLimit,
    RedirectJunk,
    Suspended,
    Disabled,
}

impl Note {
    pub fn as_str(self) -> &'static str {
        match self {
            Note::MissingMailbox => "missing_mailbox",
            Note::CreateLimit => "create_limit",
            Note::JunkKept => "junk_kept",
            Note::RedirectPolicy => "redirect_policy",
            Note::RedirectLimit => "redirect_limit",
            Note::RedirectAttachment => "redirect_attachment",
            Note::RedirectDailyLimit => "redirect_daily_limit",
            Note::RedirectJunk => "redirect_junk",
            Note::Suspended => "suspended",
            Note::Disabled => "disabled",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplySource {
    VacationResponse,
    Script,
}

impl ReplySource {
    pub fn as_str(self) -> &'static str {
        match self {
            ReplySource::VacationResponse => "vacation_response",
            ReplySource::Script => "script",
        }
    }
}

/// An automatic reply to queue, if its claim succeeds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedReply {
    pub source: ReplySource,
    /// The envelope sender of the message answered.
    pub to: String,
    pub from: String,
    pub from_name: String,
    pub subject: String,
    /// Plain text, or (`mime`) a complete MIME entity used as given.
    pub body: String,
    pub mime: bool,
    /// Without angle brackets.
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    /// Hex SHA-256 of the response identity.
    pub tracking_key: String,
    pub interval_seconds: u64,
}

/// An automatic reply that was or was not sent, for the trace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoReplyTrace {
    /// `vacation_response` or `script`.
    pub source: &'static str,
    pub to: String,
    pub sent: bool,
    /// The code of docs/sieve.md 3.6 when not sent.
    pub reason: Option<&'static str>,
    pub queue_id: Option<String>,
}

/// What the filter did for one recipient, for the trace (docs/sieve.md
/// 3.9).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilterTrace {
    pub recipient: String,
    /// The script's name; None when none ran.
    pub script: Option<String>,
    /// `kept`, `filed`, `discarded`, `rejected`, `error` or `skipped`.
    pub result: &'static str,
    /// Where it was stored: `(path, role)`.
    pub mailboxes: Vec<(String, Option<String>)>,
    pub notes: Vec<&'static str>,
    /// `line L, column C: …`.
    pub error: Option<String>,
    pub steps: u64,
    /// Redirect targets and their queue id.
    pub redirected: Option<(Vec<String>, String)>,
    pub autoreply: Option<AutoReplyTrace>,
    /// The mixed-recipient refusal notice: `reject` or `ereject`, and to
    /// whom.
    pub notice: Option<(&'static str, String)>,
}

/// The list of things a delivery will do for one recipient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryPlan {
    /// Empty: nothing is stored.
    pub targets: Vec<Target>,
    pub redirects: Vec<String>,
    pub reply: Option<PlannedReply>,
    pub reject: Option<Reject>,
    /// For the trace: fallbacks, ignored actions, errors.
    pub notes: Vec<Note>,
    pub script: Option<(ScriptId, Seq)>,
    pub error: Option<RuntimeError>,
    /// The script's name, for the trace.
    pub script_name: Option<String>,
    /// Filters did not run (off, suspended, no script).
    pub skipped: bool,
    pub steps: u64,
    /// Stored instead if the daily redirect cap stops the redirects and
    /// no other target keeps the message.
    pub redirect_fallback: Option<Target>,
    /// The responder declined: why, for the trace.
    pub reply_declined: Option<AutoReplyTrace>,
    /// Queue the stored email for the iMIP worker.
    pub imip: bool,
    /// The address redirected copies are sent from.
    pub redirect_from: String,
    /// The script's error count before this delivery, for the notice.
    pub error_count: u64,
    pub(crate) junk: bool,
}

/// What one recipient's delivery did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryOutcome {
    pub stored: Vec<Delivered>,
    pub discarded: bool,
    pub rejected: Option<Reject>,
    pub queue_ids: Vec<String>,
    /// For the message trace.
    pub trace: FilterTrace,
}

/// Facts from the message's header the plan needs.
#[derive(Clone, Debug, Default)]
pub(crate) struct HeaderFacts {
    pub delivered_to: Vec<String>,
    pub auto_submitted: Vec<String>,
    pub list: bool,
    pub precedence: Vec<String>,
    /// Addresses in To, Cc, Bcc and the Resent- fields, lowercase.
    pub recipients: Vec<String>,
    pub subject: Option<String>,
    pub message_id: Option<String>,
    pub references: Vec<String>,
}

impl HeaderFacts {
    pub fn of(raw: &[u8]) -> Self {
        let values = |name: &str| rp_mime::header_values(raw, name);
        let addresses = |name: &str| {
            rp_mime::header_addresses(raw, name)
                .into_iter()
                .filter_map(|a| a.address)
                .map(|a| normalize_address(&a))
                .collect::<Vec<_>>()
        };
        let mut recipients = Vec::new();
        for name in ["to", "cc", "bcc", "resent-to", "resent-cc", "resent-bcc"] {
            recipients.extend(addresses(name));
        }
        let list = [
            "list-id",
            "list-help",
            "list-subscribe",
            "list-unsubscribe",
            "list-post",
            "list-owner",
            "list-archive",
        ]
        .iter()
        .any(|name| !values(name).is_empty());
        let message_id = values("message-id")
            .last()
            .and_then(|v| rp_mime::message_ids(v).into_iter().next());
        let mut references = values("references")
            .iter()
            .flat_map(|v| rp_mime::message_ids(v))
            .collect::<Vec<_>>();
        if references.is_empty()
            && let Some(parent) = values("in-reply-to")
                .last()
                .and_then(|v| rp_mime::message_ids(v).into_iter().next())
        {
            references.push(parent);
        }
        Self {
            delivered_to: addresses("delivered-to"),
            auto_submitted: values("auto-submitted"),
            list,
            precedence: values("precedence"),
            recipients,
            subject: rp_mime::decoded_header_values(raw, "subject").pop(),
            message_id,
            references,
        }
    }
}

/// Everything the pure part of planning works from.
pub(crate) struct PlanInput<'a> {
    pub account: &'a Account,
    pub policy: &'a FilterPolicy,
    pub mailboxes: &'a [Mailbox],
    /// The account's addresses, lowercase, the login first.
    pub addresses: &'a [String],
    pub source: InboundSource,
    pub envelope_from: &'a str,
    pub rcpt: &'a str,
    pub junk: bool,
    pub facts: &'a HeaderFacts,
    pub vacation: &'a VacationRecord,
    pub now: i64,
    /// The active script: id, modseq, name, whether it requires
    /// `spamtest`, and its error count.
    pub script: Option<(ScriptId, Seq, String, bool, u64)>,
    /// The filter was skipped for this reason.
    pub skip: Option<Note>,
    /// Redirect targets that are local recipients.
    pub local_targets: &'a [String],
    pub has_calendar_part: bool,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `SHA-256("vr" ‖ modseq)` (docs/sieve.md 3.6).
pub(crate) fn vacation_key(modseq: Seq) -> String {
    let mut hash = Sha256::new();
    hash.update(b"vr");
    hash.update(modseq.to_string().as_bytes());
    hex(&hash.finalize())
}

/// `SHA-256("script" ‖ script id ‖ identity)`.
pub(crate) fn script_reply_key(script: ScriptId, identity: &[u8; 32]) -> String {
    let mut hash = Sha256::new();
    hash.update(b"script");
    hash.update(script.to_string().as_bytes());
    hash.update(identity);
    hex(&hash.finalize())
}

/// IMAP flags as a filter set them, as stored keywords (docs/sieve.md
/// 3.3): system flags become bits, `\Deleted` and `\Recent` are ignored,
/// other valid keywords are kept, lowercase, at most 30.
pub(crate) fn keywords_of(flags: &[String]) -> KeywordSet {
    let mut set = KeywordSet::default();
    for flag in flags {
        let lower = flag.to_ascii_lowercase();
        let bit = match lower.as_str() {
            "\\seen" => Some(flags::SEEN),
            "\\flagged" => Some(flags::FLAGGED),
            "\\answered" => Some(flags::ANSWERED),
            "\\draft" => Some(flags::DRAFT),
            "\\deleted" | "\\recent" => continue,
            _ => None,
        };
        if let Some(bit) = bit {
            set.sys_flags |= bit;
            continue;
        }
        if lower.starts_with('\\') {
            continue;
        }
        if let Some(keyword) = keyword::normalize(&lower) {
            match keyword::system_flag(&keyword) {
                Some(bit) => set.sys_flags |= bit,
                None if set.keywords.len() < MAX_FILTER_KEYWORDS => set.keywords.push(keyword),
                None => {}
            }
        }
    }
    set.keywords.sort();
    set.keywords.dedup();
    set
}

fn union(a: &KeywordSet, b: &KeywordSet) -> KeywordSet {
    let mut keywords: Vec<String> = a.keywords.iter().chain(&b.keywords).cloned().collect();
    keywords.sort();
    keywords.dedup();
    KeywordSet {
        sys_flags: a.sys_flags | b.sys_flags,
        keywords,
    }
}

const AUTOMATED_LOCAL_PARTS: [&str; 7] = [
    "mailer-daemon",
    "listserv",
    "majordomo",
    "noreply",
    "no-reply",
    "do-not-reply",
    "donotreply",
];

/// Why the responder must not answer, if it must not (docs/sieve.md 3.6,
/// conditions 1 to 6; 7 is checked in the delivery transaction).
fn reply_refusal(
    input: &PlanInput<'_>,
    stored: bool,
    extra_addresses: &[String],
) -> Option<&'static str> {
    let sender = normalize_address(input.envelope_from);
    if !stored {
        return Some("not_stored");
    }
    if input.junk {
        return Some("spam");
    }
    if sender.is_empty() || input.source == InboundSource::Dsn {
        return Some("null_sender");
    }
    if input.addresses.contains(&sender) {
        return Some("own_address");
    }
    let facts = input.facts;
    if facts
        .auto_submitted
        .iter()
        .any(|v| !v.trim().eq_ignore_ascii_case("no"))
    {
        return Some("auto_submitted");
    }
    if facts.list {
        return Some("list");
    }
    if facts.precedence.iter().any(|v| {
        let v = v.trim().to_ascii_lowercase();
        v == "bulk" || v == "list" || v == "junk"
    }) {
        return Some("bulk");
    }
    let local = sender.rsplit_once('@').map_or(sender.as_str(), |(l, _)| l);
    if AUTOMATED_LOCAL_PARTS.contains(&local)
        || local.starts_with("owner-")
        || local.ends_with("-request")
    {
        return Some("automated_sender");
    }
    let rcpt = normalize_address(input.rcpt);
    let addressed = facts.recipients.iter().any(|r| {
        input.addresses.contains(r) || *r == rcpt || extra_addresses.iter().any(|a| a == r)
    });
    if !addressed {
        return Some("not_addressed");
    }
    None
}

/// The address replies and redirects come from: the `rcpt` address if it
/// is the account's, else its primary address.
fn own_from(input: &PlanInput<'_>) -> String {
    let rcpt = normalize_address(input.rcpt);
    if input.addresses.contains(&rcpt) {
        rcpt
    } else {
        input
            .addresses
            .first()
            .cloned()
            .unwrap_or_else(|| input.account.login.clone())
    }
}

fn reply_subject(configured: Option<&str>, original: Option<&str>) -> String {
    let clean = |s: &str| {
        s.chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect::<String>()
            .trim()
            .to_owned()
    };
    match (configured.map(clean), original.map(clean)) {
        (Some(subject), _) if !subject.is_empty() => subject,
        (_, Some(original)) if !original.is_empty() => format!("Auto: {original}"),
        _ => "Automated reply".to_owned(),
    }
}

/// A `:mime` reason may be used as it is: a header block of ASCII fields,
/// a blank line, a body.
fn valid_mime_reason(reason: &str) -> bool {
    let normalized = reason.replace("\r\n", "\n");
    let Some((header, _)) = normalized.split_once("\n\n") else {
        return false;
    };
    !header.is_empty()
        && header.is_ascii()
        && header.lines().all(|line| {
            line.starts_with([' ', '\t'])
                || line
                    .split_once(':')
                    .is_some_and(|(name, _)| !name.is_empty() && !name.contains(' '))
        })
}

fn loop_error(message: &str) -> RuntimeError {
    RuntimeError {
        line: 0,
        column: 0,
        code: RuntimeCode::Loop,
        message: message.to_owned(),
    }
}

/// `fileinto :create` of a name the server will not create. The name is
/// shown escaped: what is wrong with it is often invisible.
fn bad_name_error(path: &str) -> RuntimeError {
    let shown: String = path.chars().take(200).collect();
    RuntimeError {
        line: 0,
        column: 0,
        code: RuntimeCode::BadMailboxName,
        message: format!(
            "{shown:?} is not a valid name for a new mailbox: each level is 1 to 255 \
             assigned Unicode characters in NFC, without control characters or line separators"
        ),
    }
}

impl DeliveryPlan {
    /// The error as the trace and the script's record show it.
    pub fn error_text(&self) -> Option<String> {
        self.error.as_ref().map(|e| {
            if e.line == 0 {
                e.message.clone()
            } else {
                format!("line {}, column {}: {}", e.line, e.column, e.message)
            }
        })
    }

    /// The trace of a plan that refused the message at DATA, when every
    /// recipient refused and nothing was executed.
    pub fn refused_trace(&self, rcpt: &str) -> FilterTrace {
        FilterTrace {
            recipient: normalize_address(rcpt),
            script: self.script_name.clone(),
            result: "rejected",
            notes: self.notes.iter().map(|n| n.as_str()).collect(),
            steps: self.steps,
            ..FilterTrace::default()
        }
    }

    /// A plan stores nothing and refuses nothing: the message is
    /// discarded for this recipient.
    pub fn is_discard(&self) -> bool {
        self.targets.is_empty() && self.reject.is_none()
    }
}

/// The mailboxes a filter can file into: all but the notes folder, which
/// takes only an assistant's notes (docs/virtual-folders.md 2, rule 7). A
/// `fileinto` aimed at it finds no mailbox and goes where the default goes.
pub(crate) fn filing_mailboxes(mut mailboxes: Vec<Mailbox>) -> Vec<Mailbox> {
    mailboxes.retain(|m| m.role.as_deref() != Some(crate::note::NOTES_ROLE));
    mailboxes
}

/// The default destination: the INBOX, or Junk with `$junk` for a junk
/// verdict (falling back to the INBOX, still marked).
fn default_target(mailboxes: &[Mailbox], junk: bool) -> Option<(MailboxId, KeywordSet)> {
    let inbox = by_role(mailboxes, "inbox")?;
    if junk {
        let target = by_role(mailboxes, "junk").unwrap_or(inbox);
        Some((target.id, keyword::split([keyword::JUNK])))
    } else {
        Some((inbox.id, KeywordSet::default()))
    }
}

/// Turns the interpreter's outcome into a plan. Pure: every lookup it
/// needs is in `input`.
pub(crate) fn build_plan(input: &PlanInput<'_>, outcome: Option<&Outcome>) -> DeliveryPlan {
    let (default_id, default_keywords) =
        default_target(input.mailboxes, input.junk).unwrap_or((0, KeywordSet::default()));
    let mut plan = DeliveryPlan {
        targets: Vec::new(),
        redirects: Vec::new(),
        reply: None,
        reject: None,
        notes: Vec::new(),
        script: input.script.as_ref().map(|s| (s.0, s.1)),
        error: None,
        script_name: input.script.as_ref().map(|s| s.2.clone()),
        skipped: outcome.is_none(),
        steps: outcome.map_or(0, |o| o.steps),
        redirect_fallback: None,
        reply_declined: None,
        imip: false,
        redirect_from: own_from(input),
        error_count: input.script.as_ref().map_or(0, |s| s.4),
        junk: input.junk,
    };
    if let Some(note) = input.skip {
        plan.notes.push(note);
    }
    let requires_spamtest = input.script.as_ref().is_some_and(|s| s.3);
    let trash = by_role(input.mailboxes, "trash").map(|m| m.id);

    // Mailbox (or path to create) -> keywords, in first-seen order.
    let mut stored: Vec<(TargetMailbox, KeywordSet)> = Vec::new();
    let add = |stored: &mut Vec<(TargetMailbox, KeywordSet)>,
               mailbox: TargetMailbox,
               keywords: KeywordSet| {
        match stored.iter_mut().find(|(m, _)| *m == mailbox) {
            Some((_, existing)) => *existing = union(existing, &keywords),
            None => stored.push((mailbox, keywords)),
        }
    };
    let default = |flags: &[String]| union(&default_keywords, &keywords_of(flags));
    let mut script_vacation: Option<&VacationAction> = None;

    let error = outcome.and_then(|o| o.error.clone());
    let actions: &[Action] = match outcome {
        Some(o) if error.is_none() => &o.actions,
        _ => &[],
    };
    let mut keep_flags = match outcome {
        None => Some(Vec::new()),
        Some(_) if error.is_some() => Some(Vec::new()),
        Some(o) => o.implicit_keep.clone(),
    };

    // Redirects first, because a loop is an error that undoes everything.
    let mut redirects: Vec<String> = Vec::new();
    let mut cancelled_by_kept_redirect = false;
    let mut cancelled_by_other = false;
    for action in actions {
        match action {
            Action::Redirect { address, copy } => {
                let address = address.trim().to_owned();
                let allowed = if input.junk {
                    plan.notes.push(Note::RedirectJunk);
                    false
                } else if input.envelope_from.is_empty() || input.source == InboundSource::Dsn {
                    plan.notes.push(Note::RedirectPolicy);
                    false
                } else {
                    match input.policy.redirect {
                        RedirectPolicy::Off => {
                            plan.notes.push(Note::RedirectPolicy);
                            false
                        }
                        RedirectPolicy::Local
                            if !input.local_targets.contains(&normalize_address(&address)) =>
                        {
                            plan.notes.push(Note::RedirectPolicy);
                            false
                        }
                        _ => true,
                    }
                };
                let duplicate = redirects.iter().any(|r| r.eq_ignore_ascii_case(&address));
                let within = redirects.len() < input.policy.max_redirects_per_message as usize;
                if allowed && !duplicate && !within {
                    plan.notes.push(Note::RedirectLimit);
                }
                if allowed && (duplicate || within) {
                    if !duplicate {
                        redirects.push(address);
                    }
                    if !copy {
                        cancelled_by_kept_redirect = true;
                    }
                }
            }
            Action::Keep { .. } | Action::Discard | Action::Reject { .. } => {
                cancelled_by_other = true;
            }
            Action::FileInto { copy: false, .. } => cancelled_by_other = true,
            _ => {}
        }
    }
    let mut error = error;
    if !redirects.is_empty() {
        let own = input
            .facts
            .delivered_to
            .iter()
            .any(|d| input.addresses.contains(d) || *d == normalize_address(input.rcpt));
        if own || input.facts.delivered_to.len() >= MAX_DELIVERED_TO {
            error = Some(loop_error(
                "mail loop: the message was already delivered to this account",
            ));
        }
    }
    if let Some(error) = error {
        // Atomic: nothing the script asked for happens (docs/sieve.md 3.1).
        plan.error = Some(error);
        plan.targets = vec![Target {
            mailbox: TargetMailbox::Id(default_id),
            keywords: default_keywords.clone(),
        }];
        plan.notes
            .retain(|n| matches!(n, Note::Suspended | Note::Disabled));
        finish_reply(input, &mut plan, None);
        set_imip(input, &mut plan);
        return plan;
    }
    // An ignored redirect never cancels the implicit keep (RFC 5228 §4.2).
    if keep_flags.is_none() && !cancelled_by_other && !cancelled_by_kept_redirect {
        keep_flags = Some(Vec::new());
    }

    let mut creates = 0;
    for action in actions {
        match action {
            Action::Keep { flags } => {
                add(&mut stored, TargetMailbox::Id(default_id), default(flags));
            }
            Action::FileInto {
                mailbox,
                mailbox_id,
                special_use,
                create,
                flags,
                ..
            } => {
                let found = mailbox_id
                    .as_deref()
                    .and_then(parse_mailbox_id)
                    .filter(|id| input.mailboxes.iter().any(|m| m.id == *id))
                    .or_else(|| {
                        special_use
                            .as_deref()
                            .and_then(role_of_attribute)
                            .and_then(|role| by_role(input.mailboxes, role))
                            .map(|m| m.id)
                    })
                    .or_else(|| by_path(input.mailboxes, mailbox).map(|m| m.id));
                let target = match found {
                    Some(id) => Some(TargetMailbox::Id(id)),
                    // A name the rule refuses goes on to the error below,
                    // within the limits or past them, blank to `trim` or
                    // not (`trim` also takes U+2028 and U+2029).
                    None if *create && !crate::organize::valid_path(mailbox) => {
                        Some(TargetMailbox::Create(mailbox.clone()))
                    }
                    None if *create => {
                        if creates < MAX_CREATES
                            && input.mailboxes.len() < MAX_MAILBOXES_FOR_CREATE
                            && !mailbox.trim().is_empty()
                        {
                            creates += 1;
                            Some(TargetMailbox::Create(mailbox.clone()))
                        } else {
                            plan.notes.push(Note::CreateLimit);
                            None
                        }
                    }
                    None => {
                        plan.notes.push(Note::MissingMailbox);
                        None
                    }
                };
                let to_trash = matches!(target, Some(TargetMailbox::Id(id)) if Some(id) == trash);
                let target = match target {
                    // Junk stays in Junk unless the script handles spam
                    // itself (docs/sieve.md 3.4).
                    Some(_) if input.junk && !requires_spamtest && !to_trash => {
                        plan.notes.push(Note::JunkKept);
                        TargetMailbox::Id(default_id)
                    }
                    // A name the server will not create (organize.rs)
                    // would fail at execution, and RFC 5490 3.2 makes that
                    // an error. Erring now keeps the run atomic and tells
                    // the user, where the default destination would not.
                    Some(TargetMailbox::Create(path)) if !crate::organize::valid_path(&path) => {
                        plan.error.get_or_insert_with(|| bad_name_error(&path));
                        TargetMailbox::Id(default_id)
                    }
                    Some(target) => target,
                    None => TargetMailbox::Id(default_id),
                };
                let mut keywords = keywords_of(flags);
                if input.junk || target == TargetMailbox::Id(default_id) {
                    keywords = union(&keywords, &default_keywords);
                }
                if stored.len() >= MAX_TARGETS && !stored.iter().any(|(m, _)| *m == target) {
                    continue;
                }
                add(&mut stored, target, keywords);
            }
            Action::Reject { reason, extended } => {
                if input.source == InboundSource::Dsn {
                    // Nobody to tell (RFC 5429 §2.1): it is a discard.
                    continue;
                }
                plan.reject = Some(Reject {
                    reason: reason.clone(),
                    extended: *extended,
                });
            }
            Action::Vacation(vacation) => script_vacation = Some(vacation),
            Action::Discard | Action::Redirect { .. } => {}
        }
    }
    if plan.reject.is_some() {
        stored.clear();
        keep_flags = None;
    }
    if let Some(flags) = &keep_flags {
        add(&mut stored, TargetMailbox::Id(default_id), default(flags));
    }
    plan.targets = stored
        .into_iter()
        .map(|(mailbox, keywords)| Target { mailbox, keywords })
        .collect();
    if !redirects.is_empty() && plan.targets.is_empty() {
        plan.redirect_fallback = Some(Target {
            mailbox: TargetMailbox::Id(default_id),
            keywords: default_keywords.clone(),
        });
    }
    plan.redirects = redirects;
    plan.notes.dedup();
    finish_reply(input, &mut plan, script_vacation);
    if plan.error.is_some() {
        // A bad `:mime` reason is a runtime error: atomic too.
        plan.targets = vec![Target {
            mailbox: TargetMailbox::Id(default_id),
            keywords: default_keywords,
        }];
        plan.redirects.clear();
        plan.redirect_fallback = None;
        plan.reject = None;
        plan.reply = None;
        plan.reply_declined = None;
        plan.notes
            .retain(|n| matches!(n, Note::Suspended | Note::Disabled));
        finish_reply(input, &mut plan, None);
    }
    set_imip(input, &mut plan);
    plan
}

fn set_imip(input: &PlanInput<'_>, plan: &mut DeliveryPlan) {
    let excluded: Vec<MailboxId> = ["junk", "trash"]
        .iter()
        .filter_map(|role| by_role(input.mailboxes, role).map(|m| m.id))
        .collect();
    plan.imip = input.has_calendar_part
        && plan.targets.iter().any(|t| match &t.mailbox {
            TargetMailbox::Id(id) => !excluded.contains(id),
            TargetMailbox::Create(_) => true,
        });
}

/// Out of office, or the script's `vacation`: at most one reply.
fn finish_reply(input: &PlanInput<'_>, plan: &mut DeliveryPlan, script: Option<&VacationAction>) {
    let stored = !plan.targets.is_empty() || plan.redirect_fallback.is_some();
    let sender = normalize_address(input.envelope_from);
    let vacation = input.vacation;
    let suspended = input.policy.suspended.is_some();
    let (source, extra, interval, key) = match script {
        Some(_) if !input.policy.vacation || suspended => return,
        Some(action) => {
            let (id, ..) = input
                .script
                .as_ref()
                .map_or((0, 0, String::new(), false, 0), |s| s.clone());
            let extra: Vec<String> = action
                .addresses
                .iter()
                .map(|a| normalize_address(a))
                .collect();
            (
                ReplySource::Script,
                extra,
                action.interval_seconds,
                script_reply_key(id, &action.identity),
            )
        }
        None => {
            let in_period = vacation.from_date.is_none_or(|from| input.now >= from)
                && vacation.to_date.is_none_or(|to| input.now < to);
            if !vacation.is_enabled || !in_period || !input.policy.vacation || suspended {
                return;
            }
            (
                ReplySource::VacationResponse,
                Vec::new(),
                u64::from(vacation.interval_days.clamp(1, 30)) * 86_400,
                vacation_key(vacation.modseq),
            )
        }
    };
    if let Some(reason) = reply_refusal(input, stored, &extra) {
        plan.reply_declined = Some(AutoReplyTrace {
            source: source.as_str(),
            to: sender,
            sent: false,
            reason: Some(reason),
            queue_id: None,
        });
        return;
    }
    let own = own_from(input);
    let (from, subject, body, mime) = match script {
        Some(action) => {
            let from = action
                .from
                .as_deref()
                .map(|f| {
                    rp_mime::header_addresses(format!("From: {f}\r\n\r\n").as_bytes(), "from")
                        .into_iter()
                        .find_map(|a| a.address)
                        .map(|a| normalize_address(&a))
                        .unwrap_or_default()
                })
                .filter(|f| input.addresses.contains(f))
                .unwrap_or(own);
            if action.mime && !valid_mime_reason(&action.reason) {
                plan.error = Some(RuntimeError {
                    line: 0,
                    column: 0,
                    code: RuntimeCode::IncompatibleActions,
                    message: "the vacation :mime reason is not a MIME entity with an ASCII header"
                        .into(),
                });
                return;
            }
            (
                from,
                reply_subject(action.subject.as_deref(), input.facts.subject.as_deref()),
                action.reason.clone(),
                action.mime,
            )
        }
        None => (
            own,
            reply_subject(vacation.subject.as_deref(), input.facts.subject.as_deref()),
            vacation
                .text_body
                .clone()
                .unwrap_or_else(|| super::DEFAULT_VACATION_BODY.to_owned()),
            false,
        ),
    };
    let mut references = input.facts.references.clone();
    if let Some(id) = &input.facts.message_id
        && !references.contains(id)
    {
        references.push(id.clone());
    }
    plan.reply = Some(PlannedReply {
        source,
        to: sender,
        from,
        from_name: input.account.display_name.clone(),
        subject,
        body,
        mime,
        in_reply_to: input.facts.message_id.clone(),
        references,
        tracking_key: key,
        interval_seconds: interval,
    });
}

fn calendar_part(node: &rp_mime::BodyNode) -> bool {
    if node.is_multipart() {
        return node.children.iter().any(calendar_part);
    }
    let (kind, sub) = (node.media_type.as_str(), node.media_subtype.as_str());
    (kind == "text" && sub == "calendar") || (kind == "application" && sub == "ics")
}

impl Mail {
    /// Reads only. Runs out of office and the active script for one
    /// recipient and returns what delivery will do.
    pub async fn plan_delivery(
        &self,
        account: &Account,
        inbound: &Inbound<'_>,
    ) -> Result<DeliveryPlan> {
        let context = lift(self.sieve_store().sieve_delivery_context(account.id).await)?;
        let mailboxes = filing_mailboxes(self.store.mailboxes(account.id).await?);
        self.plan_with(account, inbound, &context, &mailboxes, unix_now())
            .await
    }

    pub(crate) async fn plan_with(
        &self,
        account: &Account,
        inbound: &Inbound<'_>,
        context: &SieveDeliveryContext,
        mailboxes: &[Mailbox],
        now: i64,
    ) -> Result<DeliveryPlan> {
        let policy = Self::policy_of(context);
        let junk = inbound.verdict.is_some_and(|v| v.junk);
        let raw: &[u8] = &inbound.raw;
        let facts = HeaderFacts::of(raw);
        let meta = rp_mime::parse(raw);
        let has_calendar_part = calendar_part(&meta.body);

        let skip = if policy.suspended.is_some() {
            Some(super::plan::Note::Suspended)
        } else if !policy.enabled {
            Some(super::plan::Note::Disabled)
        } else {
            None
        };
        let mut script_info = None;
        let mut outcome = None;
        if skip.is_none()
            && let Some(active) = &context.active
        {
            let meta_rec = &active.meta;
            let key = (account.id, meta_rec.id, meta_rec.modseq);
            // Stored scripts were checked when written; they compile with
            // every extension, and policy applies to their actions.
            let compiled = self.sieve_cache.get_or_compile(key, || {
                rp_sieve::compile(
                    &active.content,
                    rp_sieve::Extensions::ALL,
                    &rp_sieve::CompileLimits {
                        max_bytes: usize::MAX,
                        ..rp_sieve::CompileLimits::DEFAULT
                    },
                )
                .map(|checked| checked.script)
            });
            match compiled {
                Ok(compiled) => {
                    script_info = Some((
                        meta_rec.id,
                        meta_rec.modseq,
                        meta_rec.name.clone(),
                        compiled.requires("spamtest"),
                        meta_rec.error_count,
                    ));
                    let view = MessageView::with_meta(raw, meta.clone());
                    let boxes = MailboxView(mailboxes);
                    let ctx = rp_sieve::Context {
                        message: &view,
                        mailboxes: &boxes,
                        envelope: Some(rp_sieve::Envelope {
                            from: inbound.envelope_from,
                            to: inbound.rcpt,
                        }),
                        spam: inbound.verdict.map(|v| rp_sieve::Spam {
                            value: v.spamtest,
                            text: v.spamtest_text.clone(),
                        }),
                        now: jiff::Timestamp::from_second(now)
                            .unwrap_or(jiff::Timestamp::UNIX_EPOCH),
                        zone: jiff::tz::TimeZone::system(),
                        max_steps: MAX_STEPS,
                        max_actions: MAX_ACTIONS,
                    };
                    outcome = Some(rp_sieve::run(&compiled, &ctx));
                }
                Err(errors) => {
                    tracing::warn!(account = %account.id, script = meta_rec.id,
                        errors = errors.len(), "the active script no longer compiles; ignored");
                }
            }
        }

        // Which redirect targets are local, for the `local` policy.
        let mut local_targets = Vec::new();
        if policy.redirect == RedirectPolicy::Local
            && let Some(outcome) = &outcome
        {
            for action in &outcome.actions {
                if let Action::Redirect { address, .. } = action {
                    let address = normalize_address(address);
                    if self.store.account_by_address(&address).await?.is_some() {
                        local_targets.push(address);
                    }
                }
            }
        }
        let input = PlanInput {
            account,
            policy: &policy,
            mailboxes,
            addresses: &context.addresses,
            source: inbound.source,
            envelope_from: inbound.envelope_from,
            rcpt: inbound.rcpt,
            junk,
            facts: &facts,
            vacation: &context.vacation,
            now,
            script: script_info,
            skip,
            local_targets: &local_targets,
            has_calendar_part,
        };
        let plan = build_plan(&input, outcome.as_ref());
        Ok(plan)
    }
}

#[cfg(test)]
pub(crate) fn test_input<'a>(
    account: &'a Account,
    policy: &'a FilterPolicy,
    mailboxes: &'a [Mailbox],
    addresses: &'a [String],
    facts: &'a HeaderFacts,
    vacation: &'a VacationRecord,
) -> PlanInput<'a> {
    PlanInput {
        account,
        policy,
        mailboxes,
        addresses,
        source: InboundSource::Smtp,
        envelope_from: "eva@remote.test",
        rcpt: "ana@example.org",
        junk: false,
        facts,
        vacation,
        now: 1_800_000_000,
        script: Some((7, 7, "rules".into(), false, 0)),
        skip: None,
        local_targets: &[],
        has_calendar_part: false,
    }
}
