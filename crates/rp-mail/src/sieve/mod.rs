//! Mail filters (docs/sieve.md): scripts, policy and settings, out of
//! office, delivery plans and their execution, runs on existing mail, and
//! the purge. This is the only API that reads or changes any of it;
//! ManageSieve and JMAP are thin layers over it.

mod cache;
mod deliver;
mod message;
mod notice;
mod plan;
mod run;
mod scan;

pub use plan::{
    AutoReplyTrace, DeliveryOutcome, DeliveryPlan, FilterTrace, Inbound, InboundSource, Note,
    PlannedReply, Reject, ReplySource, SpamVerdict, Target, TargetMailbox,
};
pub use rp_store::sieve::{RunId, ScriptId};
pub use run::{MAX_RUN_MESSAGES, MAX_RUN_NAME, NotAllowed, RunMeta, RunRefusal, RunState};

pub(crate) use cache::Cache;

use crate::admin::{AdminError, AdminResult, FieldError};
use crate::{Account, Mail, MailError, Result, unix_now};
use rp_core::{AccountId, Seq, domain_of};
use rp_sieve::{Code, Diagnostic, Extensions};
use rp_store::StoreError;
use rp_store::sieve::{
    DomainSieveRecord, KIND_SIEVE_SCRIPT, KIND_VACATION_RESPONSE, REDIRECT_ANY, REDIRECT_LOCAL,
    REDIRECT_OFF, ScriptMetaRecord, ScriptRecord, ScriptWrite, SieveDeliveryContext, SieveRefusal,
    SieveResult, SieveSettingsRecord, SieveStoreError, SuspensionRecord, VacationRecord,
};

/// Longest script name, in octets (RFC 9661 §2, RFC 5804 §1.6).
pub const MAX_SCRIPT_NAME: usize = 512;
/// Longest suspension reason, in characters.
pub const MAX_SUSPEND_REASON: usize = 200;
/// Longest out-of-office subject, in characters.
pub const MAX_VACATION_SUBJECT: usize = 255;
/// Longest out-of-office body, in octets.
pub const MAX_VACATION_BODY: usize = 16 * 1024;
/// The range of `replyIntervalDays`.
pub const MIN_REPLY_INTERVAL_DAYS: u32 = 1;
pub const MAX_REPLY_INTERVAL_DAYS: u32 = 30;
/// Admin limits (docs/sieve.md 6.1).
pub const MIN_SCRIPT_BYTES: u64 = 1024;
pub const MAX_SCRIPT_BYTES: u64 = 1024 * 1024;
pub const MAX_SCRIPTS_LIMIT: u32 = 100;
pub const MAX_REDIRECTS_PER_MESSAGE_LIMIT: u32 = 10;
pub const MAX_REDIRECTS_PER_DAY_LIMIT: u32 = 10_000;
/// The default out-of-office body (English until `rp-i18n`).
pub const DEFAULT_VACATION_BODY: &str = "I am away and will read your message when I return.";
/// `change_log` kinds, for JMAP states.
pub const STATE_SCRIPTS: &str = KIND_SIEVE_SCRIPT;
pub const STATE_VACATION: &str = KIND_VACATION_RESPONSE;
pub const STATE_RUNS: &str = rp_store::sieve::KIND_SIEVE_RUN;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptMeta {
    pub id: ScriptId,
    pub name: String,
    pub size: u64,
    pub is_active: bool,
    /// The sequence of the last content change; the blob id is
    /// `G<id>-<modseq>`.
    pub modseq: Seq,
    pub created_at: i64,
    pub updated_at: i64,
    /// Written by the webmail's rule editor (docs/sieve.md 2.4).
    pub generated: bool,
    pub error_count: u64,
    pub last_error: Option<String>,
    pub last_error_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Script {
    pub meta: ScriptMeta,
    pub content: String,
}

fn script_of(record: ScriptRecord) -> Script {
    Script {
        meta: meta_of(record.meta, &record.content),
        content: record.content,
    }
}

fn meta_of(meta: ScriptMetaRecord, content: &str) -> ScriptMeta {
    ScriptMeta {
        id: meta.id,
        name: meta.name,
        size: meta.size,
        is_active: meta.is_active,
        modseq: meta.modseq,
        created_at: meta.created_at,
        updated_at: meta.updated_at,
        generated: rp_sieve::marker::is_generated(content),
        error_count: meta.error_count,
        last_error: meta.last_error,
        last_error_at: meta.last_error_at,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedirectPolicy {
    Any,
    /// Only to local recipients.
    Local,
    Off,
}

impl RedirectPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Any => REDIRECT_ANY,
            Self::Local => REDIRECT_LOCAL,
            Self::Off => REDIRECT_OFF,
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            REDIRECT_ANY => Some(Self::Any),
            REDIRECT_LOCAL => Some(Self::Local),
            REDIRECT_OFF => Some(Self::Off),
            _ => None,
        }
    }
}

/// An administrator paused the account's filters and out of office.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suspension {
    /// The administrator's login.
    pub by: Option<String>,
    pub at: i64,
    pub reason: Option<String>,
}

/// The effective policy for one account: server values, then the
/// domain's overrides, then the account's suspension.
#[derive(Clone, Debug)]
pub struct FilterPolicy {
    pub enabled: bool,
    pub managesieve: bool,
    pub max_script_bytes: u64,
    pub max_scripts: u32,
    pub redirect: RedirectPolicy,
    pub max_redirects_per_message: u32,
    pub max_redirects_per_day: u32,
    pub vacation: bool,
    pub suspended: Option<Suspension>,
    /// What scripts of this account may `require`.
    pub extensions: Extensions,
}

impl FilterPolicy {
    fn of(
        settings: &SieveSettingsRecord,
        domain: Option<&DomainSieveRecord>,
        suspension: Option<SuspensionRecord>,
    ) -> Self {
        let enabled = domain.and_then(|d| d.enabled).unwrap_or(settings.enabled);
        let redirect = domain
            .and_then(|d| d.redirect.as_deref())
            .unwrap_or(&settings.redirect);
        let vacation = domain.and_then(|d| d.vacation).unwrap_or(settings.vacation);
        let mut extensions = Extensions::ALL;
        if !vacation {
            extensions = extensions.without("vacation").without("vacation-seconds");
        }
        Self {
            enabled,
            managesieve: settings.managesieve,
            max_script_bytes: settings.max_script_bytes,
            max_scripts: settings.max_scripts,
            redirect: RedirectPolicy::parse(redirect).unwrap_or(RedirectPolicy::Any),
            max_redirects_per_message: settings.max_redirects_per_message,
            max_redirects_per_day: domain
                .and_then(|d| d.max_redirects_per_day)
                .unwrap_or(settings.max_redirects_per_day),
            vacation,
            suspended: suspension.map(|s| Suspension {
                by: s.by,
                at: s.at,
                reason: s.reason,
            }),
            extensions,
        }
    }

    /// The per-message redirect limit in effect: 0 when redirect is off.
    pub fn redirects_per_message(&self) -> u32 {
        if self.redirect == RedirectPolicy::Off {
            0
        } else {
            self.max_redirects_per_message
        }
    }

    pub(crate) fn limits(&self) -> rp_sieve::CompileLimits {
        rp_sieve::CompileLimits {
            max_bytes: usize::try_from(self.max_script_bytes).unwrap_or(usize::MAX),
            max_redirects: self.redirects_per_message(),
            ..rp_sieve::CompileLimits::DEFAULT
        }
    }

    /// Writes are refused while filters are off or suspended.
    fn writable(&self) -> bool {
        self.enabled && self.suspended.is_none()
    }
}

/// Why a script change was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScriptRefusal {
    NameTaken {
        existing: ScriptId,
    },
    InvalidName,
    TooLarge,
    TooManyScripts,
    /// The content does not compile (at most 10 errors, by position), or
    /// is empty.
    Invalid(Vec<Diagnostic>),
    IsActive,
    NotFound,
    /// Filters are off for this account, or an administrator suspended
    /// them: no script or out-of-office change is accepted.
    Disabled,
}

/// Creates (`id: None`) or replaces content and/or name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PutScript {
    pub id: Option<ScriptId>,
    pub name: Option<String>,
    pub content: Option<String>,
    pub activate: bool,
}

/// The JMAP `VacationResponse` (RFC 8621 §8) of an account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VacationResponse {
    pub is_enabled: bool,
    pub from_date: Option<i64>,
    pub to_date: Option<i64>,
    pub subject: Option<String>,
    pub text_body: Option<String>,
    pub reply_interval_days: u32,
    /// The change sequence of the last change; 0 if never saved.
    pub modseq: Seq,
}

fn vacation_of(record: VacationRecord) -> VacationResponse {
    VacationResponse {
        is_enabled: record.is_enabled,
        from_date: record.from_date,
        to_date: record.to_date,
        subject: record.subject,
        text_body: record.text_body,
        reply_interval_days: record.interval_days,
        modseq: record.modseq,
    }
}

/// A change to the `VacationResponse`. `None` leaves a property alone;
/// `Some(None)` clears it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VacationChange {
    pub is_enabled: Option<bool>,
    pub from_date: Option<Option<i64>>,
    pub to_date: Option<Option<i64>>,
    pub subject: Option<Option<String>>,
    pub text_body: Option<Option<String>>,
    pub reply_interval_days: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VacationRefusal {
    /// The property (its JMAP name) breaks a rule of docs/sieve.md 5.3.
    InvalidProperty(&'static str),
    /// Suspended by an administrator, or out of office not allowed.
    Disabled,
}

/// The server's settings (`GET /api/admin/sieve/settings`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SieveSettings {
    pub enabled: bool,
    pub manage_sieve: bool,
    pub max_script_bytes: u64,
    pub max_scripts: u32,
    pub redirect: RedirectPolicy,
    pub max_redirects_per_message: u32,
    pub max_redirects_per_day: u32,
    pub vacation: bool,
    pub revision: i64,
}

fn settings_of(record: &SieveSettingsRecord) -> SieveSettings {
    SieveSettings {
        enabled: record.enabled,
        manage_sieve: record.managesieve,
        max_script_bytes: record.max_script_bytes,
        max_scripts: record.max_scripts,
        redirect: RedirectPolicy::parse(&record.redirect).unwrap_or(RedirectPolicy::Any),
        max_redirects_per_message: record.max_redirects_per_message,
        max_redirects_per_day: record.max_redirects_per_day,
        vacation: record.vacation,
        revision: record.revision,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SieveSettingsChange {
    pub enabled: Option<bool>,
    pub manage_sieve: Option<bool>,
    pub max_script_bytes: Option<u64>,
    pub max_scripts: Option<u32>,
    /// `any`, `local` or `off`; anything else is `value.invalid`.
    pub redirect: Option<String>,
    pub max_redirects_per_message: Option<u32>,
    pub max_redirects_per_day: Option<u32>,
    pub vacation: Option<bool>,
}

/// The values in effect for a domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveDomainSieve {
    pub enabled: bool,
    pub redirect: RedirectPolicy,
    pub max_redirects_per_day: u32,
    pub vacation: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainSieveSettings {
    pub domain: String,
    pub enabled: Option<bool>,
    pub redirect: Option<RedirectPolicy>,
    pub max_redirects_per_day: Option<u32>,
    pub vacation: Option<bool>,
    pub effective: EffectiveDomainSieve,
}

/// `None` leaves an override alone; `Some(None)` uses the server value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DomainSieveChange {
    pub enabled: Option<Option<bool>>,
    pub redirect: Option<Option<String>>,
    pub max_redirects_per_day: Option<Option<u32>>,
    pub vacation: Option<Option<bool>>,
}

/// What an administrator sees of a user's filters (docs/sieve.md 6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserFilters {
    pub account: AccountId,
    pub suspension: Option<Suspension>,
    pub policy: FilterPolicy,
    pub scripts: Vec<ScriptMeta>,
    /// The active script with its content.
    pub active: Option<Script>,
    pub vacation: VacationResponse,
}

impl PartialEq for FilterPolicy {
    fn eq(&self, other: &Self) -> bool {
        self.enabled == other.enabled
            && self.managesieve == other.managesieve
            && self.max_script_bytes == other.max_script_bytes
            && self.max_scripts == other.max_scripts
            && self.redirect == other.redirect
            && self.max_redirects_per_message == other.max_redirects_per_message
            && self.max_redirects_per_day == other.max_redirects_per_day
            && self.vacation == other.vacation
            && self.suspended == other.suspended
            && self.extensions.names() == other.extensions.names()
    }
}

impl Eq for FilterPolicy {}

/// Splits a store result into failures (outer) and refusals (inner).
pub(crate) fn split<T>(result: SieveResult<T>) -> Result<std::result::Result<T, SieveRefusal>> {
    match result {
        Ok(value) => Ok(Ok(value)),
        Err(SieveStoreError::Refused(why)) => Ok(Err(why)),
        Err(SieveStoreError::Store(error)) => Err(error.into()),
    }
}

fn script_refusal(why: SieveRefusal) -> ScriptRefusal {
    match why {
        SieveRefusal::NameTaken { existing } => ScriptRefusal::NameTaken { existing },
        SieveRefusal::TooManyScripts => ScriptRefusal::TooManyScripts,
        SieveRefusal::IsActive => ScriptRefusal::IsActive,
        SieveRefusal::NotFound | SieveRefusal::RunBusy => ScriptRefusal::NotFound,
    }
}

/// Whether `name` may name a script: 1 to 512 octets, none of RFC 9661's
/// forbidden characters (which include every control character).
pub fn valid_script_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_SCRIPT_NAME
        && !name.chars().any(
            |c| matches!(c, '\u{0}'..='\u{1f}' | '\u{7f}'..='\u{9f}' | '\u{2028}' | '\u{2029}'),
        )
}

/// Bare LF becomes CRLF (docs/sieve.md 2.3); nothing else changes.
pub fn normalize_script(content: &str) -> String {
    let mut out = String::with_capacity(content.len() + content.len() / 32);
    let mut previous = '\0';
    for c in content.chars() {
        if c == '\n' && previous != '\r' {
            out.push('\r');
        }
        out.push(c);
        previous = c;
    }
    out
}

/// The 1-based line and column (in characters) of byte `offset`.
pub(crate) fn position(text: &str, offset: usize) -> (u32, u32) {
    let before = &text[..offset.min(text.len())];
    let line = before.matches('\n').count() + 1;
    let column = before
        .rsplit('\n')
        .next()
        .map_or(0, |last| last.chars().count())
        + 1;
    (
        u32::try_from(line).unwrap_or(u32::MAX),
        u32::try_from(column).unwrap_or(u32::MAX),
    )
}

fn empty_script() -> Vec<Diagnostic> {
    vec![Diagnostic {
        line: 1,
        column: 1,
        code: Code::Syntax,
        message: "A script cannot be empty".into(),
    }]
}

fn invalid(errors: &mut Vec<FieldError>, field: &'static str, code: &'static str) {
    errors.push(FieldError::new(field, code));
}

impl Mail {
    pub(crate) fn sieve_store(&self) -> &dyn rp_store::SieveStore {
        self.store.sieve()
    }

    /// The account's effective filter policy.
    pub async fn filter_policy(&self, account: &Account) -> Result<FilterPolicy> {
        let store = self.sieve_store();
        let settings = lift(store.sieve_settings().await)?;
        let domain = match domain_of(&account.login) {
            Some(domain) => lift(store.domain_sieve_settings(domain).await)?,
            None => None,
        };
        let suspension = lift(store.sieve_suspension(account.id).await)?;
        Ok(FilterPolicy::of(&settings, domain.as_ref(), suspension))
    }

    pub(crate) fn policy_of(context: &SieveDeliveryContext) -> FilterPolicy {
        FilterPolicy::of(
            &context.settings,
            context.domain.as_ref(),
            context.suspension.clone(),
        )
    }

    /// Every script of the account, oldest first.
    pub async fn scripts(&self, account: &Account) -> Result<Vec<ScriptMeta>> {
        let records = lift(self.sieve_store().sieve_scripts(account.id).await)?;
        Ok(records.into_iter().map(|r| script_of(r).meta).collect())
    }

    /// `NotFound` (as [`MailError::is_not_found`]) for an unknown id.
    pub async fn script(&self, account: &Account, id: ScriptId) -> Result<Script> {
        lift(self.sieve_store().sieve_script(account.id, id).await)?
            .map(script_of)
            .ok_or(MailError::Store(StoreError::NotFound("script")))
    }

    pub async fn script_by_name(&self, account: &Account, name: &str) -> Result<Option<Script>> {
        Ok(lift(
            self.sieve_store()
                .sieve_script_by_name(account.id, name)
                .await,
        )?
        .map(script_of))
    }

    /// The account's JMAP state for scripts (`SieveScript`).
    pub async fn script_state(&self, account: &Account) -> Result<Seq> {
        lift(
            self.sieve_store()
                .sieve_state(account.id, STATE_SCRIPTS)
                .await,
        )
    }

    /// Checks `content` (already normalised) under `policy`: the warnings,
    /// or the errors.
    async fn compile_for(
        &self,
        account: &Account,
        policy: &FilterPolicy,
        content: &str,
    ) -> Result<std::result::Result<Vec<Diagnostic>, Vec<Diagnostic>>> {
        if content.trim().is_empty() {
            return Ok(Err(empty_script()));
        }
        let checked = match rp_sieve::compile(content, policy.extensions, &policy.limits()) {
            Ok(checked) => checked,
            Err(errors) => return Ok(Err(errors)),
        };
        let mut warnings = checked.warnings;
        let literal = checked.script.literal_mailboxes();
        if !literal.is_empty() {
            let mailboxes = self.store.mailboxes(account.id).await?;
            for name in literal {
                let exists =
                    name.eq_ignore_ascii_case("INBOX") || mailboxes.iter().any(|m| m.name == name);
                if exists {
                    continue;
                }
                let quoted = format!("\"{name}\"");
                let (line, column) = content
                    .find(&quoted)
                    .map_or((1, 1), |offset| position(content, offset));
                warnings.push(Diagnostic {
                    line,
                    column,
                    code: Code::UnknownMailbox,
                    message: format!(
                        "mailbox \"{name}\" does not exist; mail will go to the Inbox"
                    ),
                });
            }
            warnings.sort_by_key(|d| (d.line, d.column));
        }
        Ok(Ok(warnings))
    }

    /// Creates (id None) or replaces content and/or name. Checks before
    /// writing; returns the warnings. `activate` makes it the active
    /// script in the same transaction. Replacing the active script keeps
    /// it active.
    pub async fn put_script(
        &self,
        account: &Account,
        put: PutScript,
    ) -> Result<std::result::Result<(ScriptMeta, Vec<Diagnostic>), ScriptRefusal>> {
        let policy = self.filter_policy(account).await?;
        if !policy.writable() {
            return Ok(Err(ScriptRefusal::Disabled));
        }
        if let Some(name) = &put.name
            && !valid_script_name(name)
        {
            return Ok(Err(ScriptRefusal::InvalidName));
        }
        let content = put.content.as_deref().map(normalize_script);
        let mut warnings = Vec::new();
        if let Some(content) = &content {
            if content.len() as u64 > policy.max_script_bytes {
                return Ok(Err(ScriptRefusal::TooLarge));
            }
            match self.compile_for(account, &policy, content).await? {
                Ok(found) => warnings = found,
                Err(errors) => return Ok(Err(ScriptRefusal::Invalid(errors))),
            }
        } else if put.id.is_none() {
            return Ok(Err(ScriptRefusal::Invalid(empty_script())));
        }
        let write = ScriptWrite {
            id: put.id,
            name: put.name,
            content: content.clone(),
            activate: put.activate,
            max_scripts: policy.max_scripts,
            now: unix_now(),
        };
        let written = match split(self.sieve_store().put_sieve_script(account.id, write).await)? {
            Ok(written) => written,
            Err(why) => return Ok(Err(script_refusal(why))),
        };
        let content = match content {
            Some(content) => content,
            None => self.script(account, written.meta.id).await?.content,
        };
        self.changed(account.id);
        Ok(Ok((meta_of(written.meta, &content), warnings)))
    }

    /// The active script stays active.
    pub async fn rename_script(
        &self,
        account: &Account,
        id: ScriptId,
        name: &str,
    ) -> Result<std::result::Result<ScriptMeta, ScriptRefusal>> {
        let put = PutScript {
            id: Some(id),
            name: Some(name.to_owned()),
            content: None,
            activate: false,
        };
        Ok(self.put_script(account, put).await?.map(|(meta, _)| meta))
    }

    pub async fn delete_script(
        &self,
        account: &Account,
        id: ScriptId,
    ) -> Result<std::result::Result<(), ScriptRefusal>> {
        if !self.filter_policy(account).await?.writable() {
            return Ok(Err(ScriptRefusal::Disabled));
        }
        let result = split(self.sieve_store().delete_sieve_script(account.id, id).await)?;
        if result.is_ok() {
            self.changed(account.id);
        }
        Ok(result.map_err(script_refusal))
    }

    /// None deactivates whatever is active (ManageSieve SETACTIVE "").
    pub async fn activate_script(
        &self,
        account: &Account,
        id: Option<ScriptId>,
    ) -> Result<std::result::Result<(), ScriptRefusal>> {
        if !self.filter_policy(account).await?.writable() {
            return Ok(Err(ScriptRefusal::Disabled));
        }
        let store = self.sieve_store();
        let result = split(
            store
                .activate_sieve_script(account.id, id, unix_now())
                .await,
        )?;
        match result {
            Ok(changed) => {
                if !changed.is_empty() {
                    self.changed(account.id);
                }
                Ok(Ok(()))
            }
            Err(why) => Ok(Err(script_refusal(why))),
        }
    }

    /// CHECKSCRIPT and SieveScript/validate: no write, no quota check.
    /// The warnings, or the errors.
    pub async fn check_script(
        &self,
        account: &Account,
        content: &str,
    ) -> Result<std::result::Result<Vec<Diagnostic>, Vec<Diagnostic>>> {
        let policy = self.filter_policy(account).await?;
        self.compile_for(account, &policy, &normalize_script(content))
            .await
    }

    /// HAVESPACE: could a script of `size` octets be stored as `name`?
    pub async fn script_space(
        &self,
        account: &Account,
        name: &str,
        size: u64,
    ) -> Result<std::result::Result<(), ScriptRefusal>> {
        if !valid_script_name(name) {
            return Ok(Err(ScriptRefusal::InvalidName));
        }
        let policy = self.filter_policy(account).await?;
        if size > policy.max_script_bytes {
            return Ok(Err(ScriptRefusal::TooLarge));
        }
        let store = self.sieve_store();
        if lift(store.sieve_script_by_name(account.id, name).await)?.is_none() {
            let count = lift(store.sieve_scripts(account.id).await)?.len();
            if count as u64 >= u64::from(policy.max_scripts) {
                return Ok(Err(ScriptRefusal::TooManyScripts));
            }
        }
        Ok(Ok(()))
    }

    // --- out of office -----------------------------------------------------

    pub async fn vacation_response(&self, account: &Account) -> Result<VacationResponse> {
        Ok(vacation_of(lift(
            self.sieve_store().vacation_response(account.id).await,
        )?))
    }

    /// The account's JMAP state for `VacationResponse`.
    pub async fn vacation_state(&self, account: &Account) -> Result<Seq> {
        lift(
            self.sieve_store()
                .sieve_state(account.id, STATE_VACATION)
                .await,
        )
    }

    pub async fn set_vacation_response(
        &self,
        account: &Account,
        change: VacationChange,
    ) -> Result<std::result::Result<VacationResponse, VacationRefusal>> {
        let policy = self.filter_policy(account).await?;
        if policy.suspended.is_some() || !policy.vacation {
            return Ok(Err(VacationRefusal::Disabled));
        }
        let store = self.sieve_store();
        let mut record = lift(store.vacation_response(account.id).await)?;
        if let Some(enabled) = change.is_enabled {
            record.is_enabled = enabled;
        }
        if let Some(from) = change.from_date {
            record.from_date = from;
        }
        if let Some(to) = change.to_date {
            record.to_date = to;
        }
        if let Some(subject) = change.subject {
            if let Some(subject) = &subject
                && (subject.chars().count() > MAX_VACATION_SUBJECT
                    || subject.contains(['\r', '\n'])
                    || subject.chars().any(char::is_control))
            {
                return Ok(Err(VacationRefusal::InvalidProperty("subject")));
            }
            record.subject = subject;
        }
        if let Some(body) = change.text_body {
            if body.as_ref().is_some_and(|b| b.len() > MAX_VACATION_BODY) {
                return Ok(Err(VacationRefusal::InvalidProperty("textBody")));
            }
            record.text_body = body;
        }
        if let Some(days) = change.reply_interval_days {
            if !(MIN_REPLY_INTERVAL_DAYS..=MAX_REPLY_INTERVAL_DAYS).contains(&days) {
                return Ok(Err(VacationRefusal::InvalidProperty("replyIntervalDays")));
            }
            record.interval_days = days;
        }
        if let (Some(from), Some(to)) = (record.from_date, record.to_date)
            && from >= to
        {
            return Ok(Err(VacationRefusal::InvalidProperty("toDate")));
        }
        record.updated_at = unix_now();
        let saved = lift(store.set_vacation_response(account.id, record).await)?;
        self.changed(account.id);
        Ok(Ok(vacation_of(saved)))
    }

    // --- admin -------------------------------------------------------------

    pub async fn sieve_settings(&self) -> Result<SieveSettings> {
        Ok(settings_of(&lift(
            self.sieve_store().sieve_settings().await,
        )?))
    }

    /// Validation errors are `value.invalid` (not a known value) and
    /// `value.range` (outside docs/sieve.md 6.1's limits).
    pub async fn update_sieve_settings(
        &self,
        change: SieveSettingsChange,
    ) -> AdminResult<SieveSettings> {
        let store = self.sieve_store();
        let mut record = lift(store.sieve_settings().await)?;
        let mut errors = Vec::new();
        if let Some(enabled) = change.enabled {
            record.enabled = enabled;
        }
        if let Some(on) = change.manage_sieve {
            record.managesieve = on;
        }
        if let Some(vacation) = change.vacation {
            record.vacation = vacation;
        }
        if let Some(bytes) = change.max_script_bytes {
            if (MIN_SCRIPT_BYTES..=MAX_SCRIPT_BYTES).contains(&bytes) {
                record.max_script_bytes = bytes;
            } else {
                invalid(&mut errors, "maxScriptBytes", "value.range");
            }
        }
        if let Some(n) = change.max_scripts {
            if (1..=MAX_SCRIPTS_LIMIT).contains(&n) {
                record.max_scripts = n;
            } else {
                invalid(&mut errors, "maxScripts", "value.range");
            }
        }
        if let Some(redirect) = change.redirect {
            match RedirectPolicy::parse(&redirect) {
                Some(policy) => record.redirect = policy.as_str().to_owned(),
                None => invalid(&mut errors, "redirect", "value.invalid"),
            }
        }
        if let Some(n) = change.max_redirects_per_message {
            if n <= MAX_REDIRECTS_PER_MESSAGE_LIMIT {
                record.max_redirects_per_message = n;
            } else {
                invalid(&mut errors, "maxRedirectsPerMessage", "value.range");
            }
        }
        if let Some(n) = change.max_redirects_per_day {
            if n <= MAX_REDIRECTS_PER_DAY_LIMIT {
                record.max_redirects_per_day = n;
            } else {
                invalid(&mut errors, "maxRedirectsPerDay", "value.range");
            }
        }
        if !errors.is_empty() {
            return Err(AdminError::Invalid(errors));
        }
        record.updated_at = unix_now();
        let saved = lift(store.update_sieve_settings(record).await)?;
        tracing::info!(revision = saved.revision, "mail filter settings changed");
        Ok(settings_of(&saved))
    }

    /// `NotFound` for an unknown domain.
    pub async fn domain_sieve_settings(&self, domain: &str) -> AdminResult<DomainSieveSettings> {
        let domain = crate::admin::normalize_domain(domain).ok_or(AdminError::NotFound)?;
        if !self
            .store
            .domain_exists(&domain)
            .await
            .map_err(MailError::from)?
        {
            return Err(AdminError::NotFound);
        }
        let store = self.sieve_store();
        let settings = lift(store.sieve_settings().await)?;
        let record = lift(store.domain_sieve_settings(&domain).await)?.unwrap_or_default();
        Ok(domain_settings_of(domain, &settings, &record))
    }

    pub async fn update_domain_sieve_settings(
        &self,
        domain: &str,
        change: DomainSieveChange,
    ) -> AdminResult<DomainSieveSettings> {
        let current = self.domain_sieve_settings(domain).await?;
        let mut record = DomainSieveRecord {
            enabled: current.enabled,
            redirect: current.redirect.map(|r| r.as_str().to_owned()),
            max_redirects_per_day: current.max_redirects_per_day,
            vacation: current.vacation,
            updated_at: unix_now(),
        };
        let mut errors = Vec::new();
        if let Some(enabled) = change.enabled {
            record.enabled = enabled;
        }
        if let Some(vacation) = change.vacation {
            record.vacation = vacation;
        }
        if let Some(redirect) = change.redirect {
            match redirect.as_deref().map(RedirectPolicy::parse) {
                None => record.redirect = None,
                Some(Some(policy)) => record.redirect = Some(policy.as_str().to_owned()),
                Some(None) => invalid(&mut errors, "redirect", "value.invalid"),
            }
        }
        if let Some(per_day) = change.max_redirects_per_day {
            if per_day.is_some_and(|n| n > MAX_REDIRECTS_PER_DAY_LIMIT) {
                invalid(&mut errors, "maxRedirectsPerDay", "value.range");
            } else {
                record.max_redirects_per_day = per_day;
            }
        }
        if !errors.is_empty() {
            return Err(AdminError::Invalid(errors));
        }
        let store = self.sieve_store();
        match store
            .set_domain_sieve_settings(&current.domain, record)
            .await
        {
            Ok(()) => {}
            Err(SieveStoreError::Store(StoreError::NotFound(_))) => {
                return Err(AdminError::NotFound);
            }
            Err(error) => return Err(AdminError::Mail(store_error(error))),
        }
        tracing::info!(domain = %current.domain, "mail filter settings of a domain changed");
        self.domain_sieve_settings(&current.domain).await
    }

    /// Pauses (`Some(reason)`; an empty reason is none) or resumes (`None`)
    /// the account's filters and out of office. The reason is at most 200
    /// characters (`value.invalid`).
    pub async fn suspend_filters(
        &self,
        actor: &Account,
        account: AccountId,
        reason: Option<String>,
    ) -> AdminResult<()> {
        if self
            .store
            .account_info(account)
            .await
            .map_err(MailError::from)?
            .is_none()
        {
            return Err(AdminError::NotFound);
        }
        let record = match reason {
            None => None,
            Some(reason) => {
                let reason = reason.trim().to_owned();
                if reason.chars().count() > MAX_SUSPEND_REASON
                    || reason.chars().any(char::is_control)
                {
                    return Err(AdminError::Invalid(vec![FieldError::new(
                        "reason",
                        "value.invalid",
                    )]));
                }
                Some(SuspensionRecord {
                    by: Some(actor.login.clone()),
                    at: unix_now(),
                    reason: (!reason.is_empty()).then_some(reason),
                })
            }
        };
        let paused = record.is_some();
        let why = record.as_ref().and_then(|r| r.reason.clone());
        lift(
            self.sieve_store()
                .set_sieve_suspension(account, record)
                .await,
        )?;
        if paused {
            tracing::warn!(actor = %actor.login, user = %account, reason = ?why,
                "mail filters paused by an administrator");
        } else {
            tracing::warn!(actor = %actor.login, user = %account,
                "mail filters resumed by an administrator");
        }
        self.changed(account);
        Ok(())
    }

    /// What an administrator sees of a user's filters. `NotFound` for an
    /// unknown account.
    pub async fn user_filters(&self, account: AccountId) -> AdminResult<UserFilters> {
        let info = self
            .store
            .account_info(account)
            .await
            .map_err(MailError::from)?
            .ok_or(AdminError::NotFound)?;
        let account = &info.account;
        let policy = self.filter_policy(account).await?;
        let records = lift(self.sieve_store().sieve_scripts(account.id).await)?;
        let scripts: Vec<Script> = records.into_iter().map(script_of).collect();
        let active = scripts.iter().find(|s| s.meta.is_active).cloned();
        Ok(UserFilters {
            account: account.id,
            suspension: policy.suspended.clone(),
            policy,
            scripts: scripts.into_iter().map(|s| s.meta).collect(),
            active,
            vacation: self.vacation_response(account).await?,
        })
    }
}

fn domain_settings_of(
    domain: String,
    settings: &SieveSettingsRecord,
    record: &DomainSieveRecord,
) -> DomainSieveSettings {
    let policy = FilterPolicy::of(settings, Some(record), None);
    DomainSieveSettings {
        domain,
        enabled: record.enabled,
        redirect: record.redirect.as_deref().and_then(RedirectPolicy::parse),
        max_redirects_per_day: record.max_redirects_per_day,
        vacation: record.vacation,
        effective: EffectiveDomainSieve {
            enabled: policy.enabled,
            redirect: policy.redirect,
            max_redirects_per_day: policy.max_redirects_per_day,
            vacation: policy.vacation,
        },
    }
}

pub(crate) fn store_error(error: SieveStoreError) -> MailError {
    match error {
        SieveStoreError::Store(error) => MailError::Store(error),
        SieveStoreError::Refused(why) => {
            MailError::Store(StoreError::Backend(format!("unexpected refusal: {why:?}")))
        }
    }
}

pub(crate) fn lift<T>(result: SieveResult<T>) -> Result<T> {
    result.map_err(store_error)
}

#[cfg(test)]
mod tests;
