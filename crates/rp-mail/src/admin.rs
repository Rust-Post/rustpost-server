//! Administration: domains, users, aliases and roles (docs/admin-api.md).
//!
//! Who may call what is the caller's business (`rp-admin-api`, the CLI).
//! What holds no matter who asks lives here: valid names, a password
//! policy, a domain that is empty before it goes, a primary address that
//! stays, and a server that keeps a server_admin.

use crate::{Account, Mail, MailError, token_hash};
use rp_core::{AccountId, domain_of, normalize_address};
use rp_store::{
    AccountUpdate, CONFLICT_DOMAIN_NOT_EMPTY, CONFLICT_LAST_SERVER_ADMIN, CONFLICT_PRIMARY_ADDRESS,
    NewAccount, StoreError,
};
use thiserror::Error;

pub use rp_store::{
    AccountInfo, AliasInfo, DirectoryFields, DirectoryUpdate, DomainInfo, Grant, ListQuery, Page,
    ROLE_DOMAIN_ADMIN, ROLE_SERVER_ADMIN, SCOPE_ALL, Totals,
};

/// Longest directory text field, in characters (docs/contacts.md 6.1).
pub const MAX_DIRECTORY_FIELD_CHARS: usize = 100;
/// Longest directory phone number, in characters.
pub const MAX_DIRECTORY_PHONE_CHARS: usize = 40;

/// Shorter passwords are refused with `password.weak`.
pub const MIN_PASSWORD_CHARS: usize = 10;
/// Longer passwords are refused; the login endpoint refuses them too.
pub const MAX_PASSWORD_BYTES: usize = 1024;
pub const MAX_DISPLAY_NAME_CHARS: usize = 256;

/// One rejected field: `field` is the request's (camelCase) name for it and
/// `code` the stable reason, such as `address.taken`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldError {
    pub field: &'static str,
    pub code: &'static str,
}

impl FieldError {
    pub const fn new(field: &'static str, code: &'static str) -> Self {
        Self { field, code }
    }
}

#[derive(Debug, Error)]
pub enum AdminError {
    #[error("invalid request: {0:?}")]
    Invalid(Vec<FieldError>),
    #[error("not found")]
    NotFound,
    /// The request is valid but the state forbids it. Carries the stable
    /// code: `domain.not_empty`, `alias.primary` or
    /// `admin.last_server_admin`.
    #[error("conflict: {0}")]
    Conflict(&'static str),
    #[error(transparent)]
    Mail(#[from] MailError),
}

impl From<StoreError> for AdminError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::NotFound(_) => Self::NotFound,
            StoreError::Conflict(CONFLICT_LAST_SERVER_ADMIN) => {
                Self::Conflict("admin.last_server_admin")
            }
            StoreError::Conflict(CONFLICT_DOMAIN_NOT_EMPTY) => Self::Conflict("domain.not_empty"),
            StoreError::Conflict(CONFLICT_PRIMARY_ADDRESS) => Self::Conflict("alias.primary"),
            other => Self::Mail(MailError::Store(other)),
        }
    }
}

pub type AdminResult<T> = std::result::Result<T, AdminError>;

fn invalid<T>(field: &'static str, code: &'static str) -> AdminResult<T> {
    Err(AdminError::Invalid(vec![FieldError::new(field, code)]))
}

/// Who is making a change, so nobody can lock themselves out and a password
/// change keeps the session that made it.
#[derive(Clone, Debug)]
pub struct Actor {
    pub account: AccountId,
    /// The caller's web session token, if it came through the web.
    pub session_token: Option<String>,
}

#[derive(Clone, Debug)]
pub struct NewUser {
    pub address: String,
    pub display_name: String,
    pub password: String,
    pub quota_bytes: Option<u64>,
    pub grants: Vec<Grant>,
    /// What the directory shows about the user besides name and addresses.
    pub directory: Option<DirectoryUpdate>,
}

/// Fields left `None` keep their value. `quota_bytes: Some(None)` makes the
/// quota unlimited.
#[derive(Clone, Debug, Default)]
pub struct UserUpdate {
    pub display_name: Option<String>,
    pub password: Option<String>,
    pub disabled: Option<bool>,
    pub quota_bytes: Option<Option<u64>>,
    pub grants: Option<Vec<Grant>>,
    pub directory: Option<DirectoryUpdate>,
}

/// Checks and normalises the directory fields (docs/contacts.md 6.1): text
/// at most 100 characters without control characters, phones at most 40 of
/// digits, spaces and `+()-./`. A blank value clears the field.
fn check_directory(
    update: Option<DirectoryUpdate>,
    errors: &mut Vec<FieldError>,
) -> Option<DirectoryUpdate> {
    let mut update = update?;
    let text =
        |value: &mut Option<Option<String>>, field: &'static str, errors: &mut Vec<FieldError>| {
            if let Some(Some(v)) = value {
                let trimmed = v.trim().to_owned();
                if trimmed.chars().count() > MAX_DIRECTORY_FIELD_CHARS
                    || trimmed.chars().any(char::is_control)
                {
                    errors.push(FieldError::new(field, "value.invalid"));
                }
                *value = Some(Some(trimmed).filter(|t| !t.is_empty()));
            }
        };
    text(&mut update.given_name, "directory.givenName", errors);
    text(&mut update.surname, "directory.surname", errors);
    text(&mut update.title, "directory.title", errors);
    text(&mut update.department, "directory.department", errors);
    for (value, field) in [
        (&mut update.work_phone, "directory.workPhone"),
        (&mut update.mobile_phone, "directory.mobilePhone"),
    ] {
        if let Some(Some(v)) = value {
            let trimmed = v.trim().to_owned();
            let ok = trimmed.chars().count() <= MAX_DIRECTORY_PHONE_CHARS
                && trimmed
                    .chars()
                    .all(|c| c.is_ascii_digit() || " +()-./".contains(c));
            if !ok {
                errors.push(FieldError::new(field, "phone.invalid"));
            }
            *value = Some(Some(trimmed).filter(|t| !t.is_empty()));
        }
    }
    (!update.is_empty()).then_some(update)
}

fn is_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-')
}

/// A lowercase DNS name with at least two labels and a non-numeric top
/// label. Internationalized names must arrive as A-labels (`xn--`).
pub fn normalize_domain(name: &str) -> Option<String> {
    let name = normalize_address(name);
    let name = name.strip_suffix('.').unwrap_or(&name);
    let labels: Vec<&str> = name.split('.').collect();
    let tld = labels.last()?;
    let valid = name.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| is_label(l))
        && !tld.bytes().all(|b| b.is_ascii_digit());
    valid.then(|| name.to_owned())
}

/// `local@domain` with an RFC 5322 dot-atom local part, lowercased.
pub fn normalize_mail_address(address: &str) -> Option<String> {
    let address = normalize_address(address);
    let (local, domain) = address.rsplit_once('@')?;
    let atext = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+/=?^_`{|}~-".contains(c);
    let local_ok = (1..=64).contains(&local.len())
        && local.split('.').all(|part| !part.is_empty())
        && local.chars().all(|c| c == '.' || atext(c));
    let domain = normalize_domain(domain)?;
    (local_ok && address.len() <= 254).then(|| format!("{local}@{domain}"))
}

fn check_password(password: &str, field: &'static str, errors: &mut Vec<FieldError>) {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        errors.push(FieldError::new(field, "password.weak"));
    } else if password.len() > MAX_PASSWORD_BYTES {
        errors.push(FieldError::new(field, "value.invalid"));
    }
}

fn check_display_name(name: &str, errors: &mut Vec<FieldError>) -> String {
    let name = name.trim();
    if name.is_empty() {
        errors.push(FieldError::new("displayName", "value.required"));
    } else if name.chars().count() > MAX_DISPLAY_NAME_CHARS || name.chars().any(char::is_control) {
        errors.push(FieldError::new("displayName", "value.invalid"));
    }
    name.to_owned()
}

impl Mail {
    /// Validates grants: known roles, `*` for server_admin and an existing
    /// domain for domain_admin. Returns them sorted without duplicates.
    async fn check_grants(
        &self,
        grants: &[Grant],
        errors: &mut Vec<FieldError>,
    ) -> crate::Result<Vec<Grant>> {
        let mut out = Vec::with_capacity(grants.len());
        for grant in grants {
            match grant.role.as_str() {
                ROLE_SERVER_ADMIN if grant.scope == SCOPE_ALL => out.push(Grant::server_admin()),
                ROLE_DOMAIN_ADMIN => match normalize_domain(&grant.scope) {
                    Some(domain) if self.store.domain_exists(&domain).await? => {
                        out.push(Grant::domain_admin(&domain));
                    }
                    Some(_) => errors.push(FieldError::new("grants", "domain.unknown")),
                    None => errors.push(FieldError::new("grants", "grant.invalid")),
                },
                _ => errors.push(FieldError::new("grants", "grant.invalid")),
            }
        }
        out.sort();
        out.dedup();
        Ok(out)
    }

    pub async fn create_domain(&self, name: &str) -> AdminResult<DomainInfo> {
        let Some(name) = normalize_domain(name) else {
            return invalid("name", "domain.invalid");
        };
        match self.store.create_domain(&name).await {
            Ok(info) => Ok(info),
            Err(StoreError::Conflict(_)) => invalid("name", "domain.taken"),
            Err(error) => Err(error.into()),
        }
    }

    pub async fn domain(&self, name: &str) -> crate::Result<Option<DomainInfo>> {
        Ok(self.store.domain_info(name).await?)
    }

    pub async fn domains(&self, query: ListQuery) -> crate::Result<Page<DomainInfo>> {
        Ok(self.store.list_domains(query).await?)
    }

    /// Only an empty domain can go: no users and no aliases.
    pub async fn delete_domain(&self, name: &str) -> AdminResult<()> {
        Ok(self.store.delete_domain(name).await?)
    }

    /// Creates a user from validated input.
    pub async fn add_user(&self, new: NewUser) -> AdminResult<AccountInfo> {
        let mut errors = Vec::new();
        let address = normalize_mail_address(&new.address);
        let mut org = None;
        match &address {
            None => errors.push(FieldError::new("address", "address.invalid")),
            Some(address) => {
                let domain = domain_of(address).unwrap_or_default();
                org = self
                    .store
                    .org_of_domain(domain)
                    .await
                    .map_err(MailError::from)?;
                if org.is_none() {
                    errors.push(FieldError::new("address", "domain.unknown"));
                } else if self
                    .store
                    .account_by_address(address)
                    .await
                    .map_err(MailError::from)?
                    .is_some()
                {
                    errors.push(FieldError::new("address", "address.taken"));
                }
            }
        }
        let display_name = check_display_name(&new.display_name, &mut errors);
        check_password(&new.password, "password", &mut errors);
        let grants = self.check_grants(&new.grants, &mut errors).await?;
        let directory = check_directory(new.directory, &mut errors);
        let (Some(address), Some(org), true) = (address, org, errors.is_empty()) else {
            return Err(AdminError::Invalid(errors));
        };

        let password_hash = rp_identity::hash_password(new.password)
            .await
            .map_err(MailError::Hash)?;
        let created = self
            .store
            .create_account_with(NewAccount {
                org,
                address,
                display_name,
                password_hash,
                quota_bytes: new.quota_bytes,
                grants,
                directory,
            })
            .await;
        let account = match created {
            Ok(account) => account,
            // Lost a race with another create of the same address.
            Err(StoreError::Conflict(_)) => return invalid("address", "address.taken"),
            Err(error) => return Err(error.into()),
        };
        self.user(account.id).await?.ok_or(AdminError::NotFound)
    }

    pub async fn user(&self, id: AccountId) -> crate::Result<Option<AccountInfo>> {
        Ok(self.store.account_info(id).await?)
    }

    pub async fn users(&self, query: ListQuery) -> crate::Result<Page<AccountInfo>> {
        Ok(self.store.list_accounts(query).await?)
    }

    /// Changing the password ends the user's other web sessions; disabling
    /// ends all of them. An actor cannot take away their own server_admin
    /// grant, by revoking, disabling or otherwise.
    pub async fn update_user(
        &self,
        actor: Option<&Actor>,
        id: AccountId,
        update: UserUpdate,
    ) -> AdminResult<AccountInfo> {
        let mut errors = Vec::new();
        let display_name = update
            .display_name
            .as_deref()
            .map(|name| check_display_name(name, &mut errors));
        if let Some(password) = &update.password {
            check_password(password, "password", &mut errors);
        }
        let grants = match &update.grants {
            Some(grants) => Some(self.check_grants(grants, &mut errors).await?),
            None => None,
        };
        let directory = check_directory(update.directory.clone(), &mut errors);
        if !errors.is_empty() {
            return Err(AdminError::Invalid(errors));
        }

        let own = actor.filter(|actor| actor.account == id);
        if own.is_some() {
            let current = self.store.grants(id).await.map_err(MailError::from)?;
            let is_admin = current.contains(&Grant::server_admin());
            let loses = update.disabled == Some(true)
                || grants
                    .as_ref()
                    .is_some_and(|g| !g.contains(&Grant::server_admin()));
            if is_admin && loses {
                return Err(AdminError::Conflict("admin.last_server_admin"));
            }
        }
        let password_hash = match update.password {
            Some(password) => Some(
                rp_identity::hash_password(password)
                    .await
                    .map_err(MailError::Hash)?,
            ),
            None => None,
        };
        let keep_session = own
            .and_then(|actor| actor.session_token.as_deref())
            .map(token_hash);
        self.store
            .update_account(
                id,
                AccountUpdate {
                    display_name,
                    password_hash,
                    disabled: update.disabled,
                    quota_bytes: update.quota_bytes,
                    grants,
                    keep_session,
                    directory,
                },
            )
            .await?;
        self.user(id).await?.ok_or(AdminError::NotFound)
    }

    /// Deletes the user with all of their mail, aliases and sessions.
    pub async fn delete_user(&self, actor: Option<&Actor>, id: AccountId) -> AdminResult<()> {
        if actor.is_some_and(|actor| actor.account == id) {
            let current = self.store.grants(id).await.map_err(MailError::from)?;
            if current.contains(&Grant::server_admin()) {
                return Err(AdminError::Conflict("admin.last_server_admin"));
            }
        }
        Ok(self.store.delete_account(id).await?)
    }

    pub async fn add_alias(&self, address: &str, user: AccountId) -> AdminResult<AliasInfo> {
        let mut errors = Vec::new();
        let address = normalize_mail_address(address);
        match &address {
            None => errors.push(FieldError::new("address", "address.invalid")),
            Some(address) => {
                let domain = domain_of(address).unwrap_or_default();
                if !self
                    .store
                    .domain_exists(domain)
                    .await
                    .map_err(MailError::from)?
                {
                    errors.push(FieldError::new("address", "domain.unknown"));
                }
            }
        }
        let owner = self.user(user).await?;
        if owner.is_none() {
            errors.push(FieldError::new("userId", "user.unknown"));
        }
        let (Some(address), Some(owner), true) = (address, owner, errors.is_empty()) else {
            return Err(AdminError::Invalid(errors));
        };
        match self.store.add_address(user, &address).await {
            Ok(()) => Ok(AliasInfo {
                address,
                account_id: user,
                account_login: owner.account.login,
            }),
            Err(StoreError::Conflict(_)) => invalid("address", "address.taken"),
            // The user went away in between.
            Err(StoreError::Backend(_)) if self.user(user).await?.is_none() => {
                invalid("userId", "user.unknown")
            }
            Err(error) => Err(error.into()),
        }
    }

    pub async fn aliases(&self, query: ListQuery) -> crate::Result<Page<AliasInfo>> {
        Ok(self.store.list_aliases(query).await?)
    }

    /// A user's login cannot be deleted as an alias.
    pub async fn delete_alias(&self, address: &str) -> AdminResult<()> {
        Ok(self.store.delete_alias(address).await?)
    }

    pub async fn grants(&self, account: AccountId) -> crate::Result<Vec<Grant>> {
        Ok(self.store.grants(account).await?)
    }

    /// Adds one grant. Returns `false` if the account already had it.
    pub async fn grant(&self, account: &Account, grant: Grant) -> AdminResult<bool> {
        let mut grants = self.grants(account.id).await?;
        if grants.contains(&grant) {
            return Ok(false);
        }
        grants.push(grant);
        let update = UserUpdate {
            grants: Some(grants),
            ..UserUpdate::default()
        };
        self.update_user(None, account.id, update).await?;
        Ok(true)
    }

    /// Removes one grant. Returns `false` if the account did not have it.
    pub async fn revoke(&self, account: &Account, grant: &Grant) -> AdminResult<bool> {
        let mut grants = self.grants(account.id).await?;
        let before = grants.len();
        grants.retain(|g| g != grant);
        if grants.len() == before {
            return Ok(false);
        }
        let update = UserUpdate {
            grants: Some(grants),
            ..UserUpdate::default()
        };
        self.update_user(None, account.id, update).await?;
        Ok(true)
    }

    /// Counts over `domains`, or the whole server.
    pub async fn totals(&self, domains: Option<Vec<String>>) -> crate::Result<Totals> {
        Ok(self.store.totals(domains).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rp_blob::FsBlobStore;
    use std::sync::Arc;
    use std::time::Duration;

    fn test_password() -> &'static str {
        static PASSWORD: std::sync::LazyLock<String> =
            std::sync::LazyLock::new(|| rp_core::AccountId::generate().to_string());
        PASSWORD.as_str()
    }

    async fn mail() -> (tempfile::TempDir, Mail) {
        let dir = tempfile::tempdir().unwrap();
        let store = rp_store_postgres::testing::store().await;
        let blobs = FsBlobStore::new(dir.path().join("blobs"));
        let mail = Mail::new(Arc::new(store), Arc::new(blobs));
        mail.create_domain("example.org").await.unwrap();
        (dir, mail)
    }

    fn new_user(address: &str) -> NewUser {
        NewUser {
            address: address.into(),
            display_name: "Ana".into(),
            password: test_password().into(),
            quota_bytes: None,
            grants: vec![],
            directory: None,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn directory_fields_are_checked_set_and_cleared() {
        let (_dir, mail) = mail().await;
        let info = mail
            .add_user(NewUser {
                directory: Some(DirectoryUpdate {
                    given_name: Some(Some(" Ana ".into())),
                    work_phone: Some(Some("+34 (91) 000-00.00".into())),
                    ..DirectoryUpdate::default()
                }),
                ..new_user("ana@example.org")
            })
            .await
            .unwrap();
        assert_eq!(info.directory.given_name.as_deref(), Some("Ana"));
        assert_eq!(
            info.directory.work_phone.as_deref(),
            Some("+34 (91) 000-00.00")
        );
        assert!(!info.directory.hidden);
        let bad = DirectoryUpdate {
            title: Some(Some("x".repeat(101))),
            department: Some(Some("a\u{7}b".into())),
            mobile_phone: Some(Some("call me".into())),
            work_phone: Some(Some("1".repeat(41))),
            ..DirectoryUpdate::default()
        };
        let update = UserUpdate {
            directory: Some(bad),
            ..UserUpdate::default()
        };
        let error = mail
            .update_user(None, info.account.id, update)
            .await
            .unwrap_err();
        assert_eq!(
            codes(error),
            [
                ("directory.title", "value.invalid"),
                ("directory.department", "value.invalid"),
                ("directory.workPhone", "phone.invalid"),
                ("directory.mobilePhone", "phone.invalid"),
            ]
        );
        // Hide, and clear with null or "": the rest stays.
        let update = UserUpdate {
            directory: Some(DirectoryUpdate {
                hidden: Some(true),
                given_name: Some(Some("  ".into())),
                work_phone: Some(None),
                title: Some(Some("Engineer".into())),
                ..DirectoryUpdate::default()
            }),
            ..UserUpdate::default()
        };
        let info = mail
            .update_user(None, info.account.id, update)
            .await
            .unwrap();
        assert!(info.directory.hidden);
        assert_eq!(info.directory.given_name, None);
        assert_eq!(info.directory.work_phone, None);
        assert_eq!(info.directory.title.as_deref(), Some("Engineer"));
        let hidden = |hidden| ListQuery {
            limit: 10,
            hidden: Some(hidden),
            ..ListQuery::default()
        };
        let page = mail.users(hidden(true)).await.unwrap();
        assert_eq!(page.items.len(), 1);
        assert!(mail.users(hidden(false)).await.unwrap().items.is_empty());
    }

    fn codes(error: AdminError) -> Vec<(&'static str, &'static str)> {
        match error {
            AdminError::Invalid(errors) => errors.iter().map(|e| (e.field, e.code)).collect(),
            other => panic!("expected a validation error, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn add_user_validates_every_field() {
        let (_dir, mail) = mail().await;
        let error = mail
            .add_user(NewUser {
                address: "not an address".into(),
                display_name: " ".into(),
                password: String::new(),
                quota_bytes: None,
                grants: vec![Grant {
                    role: "root".into(),
                    scope: "*".into(),
                }],
                directory: None,
            })
            .await
            .unwrap_err();
        assert_eq!(
            codes(error),
            [
                ("address", "address.invalid"),
                ("displayName", "value.required"),
                ("password", "password.weak"),
                ("grants", "grant.invalid"),
            ]
        );
        let unknown = mail.add_user(new_user("ana@nowhere.org")).await;
        assert_eq!(codes(unknown.unwrap_err()), [("address", "domain.unknown")]);
        let mut scoped = new_user("ana@example.org");
        scoped.grants = vec![Grant::domain_admin("nowhere.org")];
        assert_eq!(
            codes(mail.add_user(scoped).await.unwrap_err()),
            [("grants", "domain.unknown")]
        );

        let mut new = new_user("Ana@Example.org");
        new.grants = vec![Grant::domain_admin("EXAMPLE.org"), Grant::server_admin()];
        new.quota_bytes = Some(5);
        let user = mail.add_user(new).await.unwrap();
        assert_eq!(user.account.login, "ana@example.org");
        assert_eq!(user.quota_bytes, Some(5));
        assert_eq!(
            user.grants,
            [Grant::domain_admin("example.org"), Grant::server_admin()]
        );
        let taken = mail.add_user(new_user("ana@example.org")).await;
        assert_eq!(codes(taken.unwrap_err()), [("address", "address.taken")]);
        mail.add_alias("sales@example.org", user.account.id)
            .await
            .unwrap();
        let alias_taken = mail.add_user(new_user("sales@example.org")).await;
        assert_eq!(
            codes(alias_taken.unwrap_err()),
            [("address", "address.taken")]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn disabled_users_cannot_log_in_and_lose_their_sessions() {
        let (_dir, mail) = mail().await;
        let user = mail.add_user(new_user("ana@example.org")).await.unwrap();
        assert_eq!(user.last_login_at, None);
        let account = mail
            .authenticate("ana@example.org", test_password().into())
            .await
            .unwrap()
            .unwrap();
        let info = mail.user(account.id).await.unwrap().unwrap();
        assert!(info.last_login_at.is_some());

        let idle = Duration::from_secs(3600);
        let token = mail
            .open_web_session(&account, Duration::from_secs(3600))
            .await
            .unwrap();
        let disable = UserUpdate {
            disabled: Some(true),
            ..UserUpdate::default()
        };
        let info = mail.update_user(None, account.id, disable).await.unwrap();
        assert!(info.disabled);
        assert!(mail.web_session(&token, idle).await.unwrap().is_none());
        let refused = mail
            .authenticate("ana@example.org", test_password().into())
            .await;
        assert!(refused.unwrap().is_none());

        let enable = UserUpdate {
            disabled: Some(false),
            ..UserUpdate::default()
        };
        mail.update_user(None, account.id, enable).await.unwrap();
        let again = mail
            .authenticate("ana@example.org", test_password().into())
            .await;
        assert!(again.unwrap().is_some());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn password_change_keeps_only_the_actors_session() {
        let (_dir, mail) = mail().await;
        let user = mail.add_user(new_user("ana@example.org")).await.unwrap();
        let lifetime = Duration::from_secs(3600);
        let own = mail
            .open_web_session(&user.account, lifetime)
            .await
            .unwrap();
        let other = mail
            .open_web_session(&user.account, lifetime)
            .await
            .unwrap();
        let actor = Actor {
            account: user.account.id,
            session_token: Some(own.clone()),
        };
        let weak = UserUpdate {
            password: Some(String::new()),
            ..UserUpdate::default()
        };
        let error = mail.update_user(Some(&actor), user.account.id, weak).await;
        assert_eq!(codes(error.unwrap_err()), [("password", "password.weak")]);

        let new_password = rp_core::AccountId::generate().to_string();
        let change = UserUpdate {
            password: Some(new_password.clone()),
            ..UserUpdate::default()
        };
        mail.update_user(Some(&actor), user.account.id, change)
            .await
            .unwrap();
        assert!(mail.web_session(&own, lifetime).await.unwrap().is_some());
        assert!(mail.web_session(&other, lifetime).await.unwrap().is_none());
        let old = mail
            .authenticate("ana@example.org", test_password().into())
            .await;
        assert!(old.unwrap().is_none());
        let new = mail.authenticate("ana@example.org", new_password).await;
        assert!(new.unwrap().is_some());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn nobody_removes_their_own_server_admin_grant() {
        let (_dir, mail) = mail().await;
        let mut new = new_user("ana@example.org");
        new.grants = vec![Grant::server_admin()];
        let ana = mail.add_user(new).await.unwrap();
        let mut new = new_user("bea@example.org");
        new.grants = vec![Grant::server_admin()];
        let bea = mail.add_user(new).await.unwrap();
        let actor = Actor {
            account: ana.account.id,
            session_token: None,
        };
        let revoke = || UserUpdate {
            grants: Some(vec![]),
            ..UserUpdate::default()
        };
        let disable = UserUpdate {
            disabled: Some(true),
            ..UserUpdate::default()
        };
        for update in [revoke(), disable] {
            let result = mail.update_user(Some(&actor), ana.account.id, update).await;
            assert!(matches!(
                result,
                Err(AdminError::Conflict("admin.last_server_admin"))
            ));
        }
        let result = mail.delete_user(Some(&actor), ana.account.id).await;
        assert!(matches!(
            result,
            Err(AdminError::Conflict("admin.last_server_admin"))
        ));

        // Another admin may, while one is left.
        mail.update_user(Some(&actor), bea.account.id, revoke())
            .await
            .unwrap();
        let bea_actor = Actor {
            account: bea.account.id,
            session_token: None,
        };
        let result = mail
            .update_user(Some(&bea_actor), ana.account.id, revoke())
            .await;
        assert!(matches!(
            result,
            Err(AdminError::Conflict("admin.last_server_admin"))
        ));
        assert!(
            !mail
                .revoke(&bea.account, &Grant::server_admin())
                .await
                .unwrap()
        );
        assert!(
            mail.grant(&bea.account, Grant::server_admin())
                .await
                .unwrap()
        );
        assert!(
            !mail
                .grant(&bea.account, Grant::server_admin())
                .await
                .unwrap()
        );
        assert!(
            mail.revoke(&ana.account, &Grant::server_admin())
                .await
                .unwrap()
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn aliases_and_domains_keep_their_invariants() {
        let (_dir, mail) = mail().await;
        assert_eq!(
            codes(mail.create_domain("Example.org").await.unwrap_err()),
            [("name", "domain.taken")]
        );
        assert_eq!(
            codes(mail.create_domain("not a domain").await.unwrap_err()),
            [("name", "domain.invalid")]
        );
        let user = mail.add_user(new_user("ana@example.org")).await.unwrap();
        let id = user.account.id;
        assert_eq!(
            codes(mail.add_alias("bad", id).await.unwrap_err()),
            [("address", "address.invalid")]
        );
        assert_eq!(
            codes(mail.add_alias("x@nowhere.org", id).await.unwrap_err()),
            [("address", "domain.unknown")]
        );
        assert_eq!(
            codes(
                mail.add_alias("x@example.org", AccountId::generate())
                    .await
                    .unwrap_err()
            ),
            [("userId", "user.unknown")]
        );
        assert_eq!(
            codes(mail.add_alias("ana@example.org", id).await.unwrap_err()),
            [("address", "address.taken")]
        );
        let alias = mail.add_alias("Sales@example.org", id).await.unwrap();
        assert_eq!(alias.address, "sales@example.org");
        assert_eq!(alias.account_login, "ana@example.org");

        assert!(matches!(
            mail.delete_domain("example.org").await,
            Err(AdminError::Conflict("domain.not_empty"))
        ));
        assert!(matches!(
            mail.delete_alias("ana@example.org").await,
            Err(AdminError::Conflict("alias.primary"))
        ));
        mail.delete_alias("sales@example.org").await.unwrap();
        assert!(matches!(
            mail.delete_alias("sales@example.org").await,
            Err(AdminError::NotFound)
        ));
        mail.delete_user(None, id).await.unwrap();
        mail.delete_domain("example.org").await.unwrap();
        assert!(matches!(
            mail.delete_domain("example.org").await,
            Err(AdminError::NotFound)
        ));
    }

    #[test]
    fn domains_are_validated() {
        assert_eq!(
            normalize_domain("Example.ORG.").as_deref(),
            Some("example.org")
        );
        assert_eq!(
            normalize_domain("xn--caf-dma.example").as_deref(),
            Some("xn--caf-dma.example")
        );
        for bad in [
            "",
            "localhost",
            "a..b",
            "-a.org",
            "a-.org",
            "a_b.org",
            "café.org",
            "1.2.3.4",
            "a b.org",
            "%.org",
        ] {
            assert!(normalize_domain(bad).is_none(), "{bad}");
        }
        let long = format!("{}.org", "a".repeat(64));
        assert!(normalize_domain(&long).is_none());
    }

    #[test]
    fn addresses_are_validated() {
        assert_eq!(
            normalize_mail_address(" Ana.Maria+x@Example.org ").as_deref(),
            Some("ana.maria+x@example.org")
        );
        for bad in [
            "ana",
            "@example.org",
            "ana@",
            ".ana@example.org",
            "ana.@example.org",
            "a..b@example.org",
            "a b@example.org",
            "a\"b@example.org",
            "a@b@example.org",
            "ana@localhost",
        ] {
            assert!(normalize_mail_address(bad).is_none(), "{bad}");
        }
        let long = format!("{}@example.org", "a".repeat(65));
        assert!(normalize_mail_address(&long).is_none());
    }
}
