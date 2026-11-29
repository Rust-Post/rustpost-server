//! What the protocol needs from the mail domain, by script name. The
//! server implements it over `rp_mail::Mail` (`mail.rs`); tests implement
//! it in memory, so the protocol is tested without a database.

use async_trait::async_trait;
use std::fmt;

/// One compile error or warning, positioned (1-based; columns count
/// Unicode scalar values).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diag {
    pub line: u32,
    pub column: u32,
    pub message: String,
}

impl fmt::Display for Diag {
    /// `line <L>, column <C>: <message>` (docs/sieve.md section 4.1).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "line {}, column {}: {}",
            self.line, self.column, self.message
        )
    }
}

/// The service as a whole, before anyone logged in.
#[derive(Debug, Clone)]
pub struct ServiceInfo {
    /// The administrator's ManageSieve switch.
    pub enabled: bool,
    /// The server's `SIEVE` capability list, in order.
    pub extensions: Vec<String>,
    /// Redirects per message; 0 when redirect is off.
    pub max_redirects: u32,
}

/// One logged-in account's view of the service.
#[derive(Debug, Clone)]
pub struct AccountInfo {
    pub login: String,
    /// The administrator's ManageSieve switch, as for [`ServiceInfo`].
    pub service: bool,
    /// Filters are on for this account's domain.
    pub filters: bool,
    pub extensions: Vec<String>,
    pub max_redirects: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptEntry {
    pub name: String,
    pub active: bool,
}

/// Why a change was not made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    NotFound,
    NameTaken,
    InvalidName,
    TooLarge {
        max: u64,
    },
    TooManyScripts {
        max: u32,
    },
    Invalid(Vec<Diag>),
    /// The active script cannot be deleted.
    Active,
    /// Filters are off for this account.
    Disabled,
    /// An administrator paused this account's filters, with their reason.
    Suspended(Option<String>),
}

pub type Outcome<T> = anyhow::Result<Result<T, Refusal>>;

#[async_trait]
pub trait Backend: Send + Sync + 'static {
    type Account: Clone + Send + Sync + 'static;

    async fn service(&self) -> anyhow::Result<ServiceInfo>;
    /// The account if the password is right and the account may log in.
    async fn authenticate(
        &self,
        login: &str,
        password: String,
    ) -> anyhow::Result<Option<Self::Account>>;
    async fn account_info(&self, account: &Self::Account) -> anyhow::Result<AccountInfo>;
    async fn list_scripts(&self, account: &Self::Account) -> anyhow::Result<Vec<ScriptEntry>>;
    async fn get_script(
        &self,
        account: &Self::Account,
        name: &str,
    ) -> anyhow::Result<Option<String>>;
    /// Creates or replaces a script; an active script stays active.
    /// Returns the warnings.
    async fn put_script(
        &self,
        account: &Self::Account,
        name: &str,
        content: String,
    ) -> Outcome<Vec<Diag>>;
    /// Compiles without storing; no quota check. Warnings or errors.
    async fn check_script(
        &self,
        account: &Self::Account,
        content: &str,
    ) -> anyhow::Result<Result<Vec<Diag>, Vec<Diag>>>;
    async fn have_space(&self, account: &Self::Account, name: &str, size: u64) -> Outcome<()>;
    /// `None` deactivates whatever is active.
    async fn set_active(&self, account: &Self::Account, name: Option<&str>) -> Outcome<()>;
    async fn rename_script(&self, account: &Self::Account, old: &str, new: &str) -> Outcome<()>;
    async fn delete_script(&self, account: &Self::Account, name: &str) -> Outcome<()>;
}
