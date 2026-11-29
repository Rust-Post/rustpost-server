//! [`Backend`] over `rp_mail::Mail`: ManageSieve names scripts, the mail
//! domain numbers them, so every command looks the name up first.

use crate::backend::{AccountInfo, Backend, Diag, Outcome, Refusal, ScriptEntry, ServiceInfo};
use async_trait::async_trait;
use rp_mail::sieve::{FilterPolicy, PutScript, RedirectPolicy, ScriptRefusal};
use rp_mail::{Account, Mail};

pub struct MailBackend {
    mail: Mail,
}

impl MailBackend {
    pub fn new(mail: Mail) -> Self {
        Self { mail }
    }

    async fn policy(&self, account: &Account) -> anyhow::Result<FilterPolicy> {
        Ok(self.mail.filter_policy(account).await?)
    }

    /// The refusal, with the limits it names filled in.
    async fn refusal(&self, account: &Account, refusal: ScriptRefusal) -> anyhow::Result<Refusal> {
        Ok(match refusal {
            ScriptRefusal::NameTaken { .. } => Refusal::NameTaken,
            ScriptRefusal::InvalidName => Refusal::InvalidName,
            ScriptRefusal::TooLarge => Refusal::TooLarge {
                max: self.policy(account).await?.max_script_bytes,
            },
            ScriptRefusal::TooManyScripts => Refusal::TooManyScripts {
                max: self.policy(account).await?.max_scripts,
            },
            ScriptRefusal::Invalid(errors) => Refusal::Invalid(diags(&errors)),
            ScriptRefusal::IsActive => Refusal::Active,
            ScriptRefusal::NotFound => Refusal::NotFound,
            ScriptRefusal::Disabled => Refusal::Disabled,
        })
    }

    /// Writes are refused while an administrator paused the filters.
    async fn suspended(&self, account: &Account) -> anyhow::Result<Option<Refusal>> {
        let policy = self.policy(account).await?;
        Ok(policy
            .suspended
            .map(|suspension| Refusal::Suspended(suspension.reason)))
    }

    async fn id_of(&self, account: &Account, name: &str) -> anyhow::Result<Option<i64>> {
        Ok(self
            .mail
            .script_by_name(account, name)
            .await?
            .map(|script| script.meta.id))
    }
}

fn diags(list: &[rp_sieve::Diagnostic]) -> Vec<Diag> {
    list.iter()
        .map(|d| Diag {
            line: d.line,
            column: d.column,
            message: d.message.clone(),
        })
        .collect()
}

fn names(extensions: rp_sieve::Extensions) -> Vec<String> {
    extensions.names().into_iter().map(str::to_owned).collect()
}

#[async_trait]
impl Backend for MailBackend {
    type Account = Account;

    async fn service(&self) -> anyhow::Result<ServiceInfo> {
        let settings = self.mail.sieve_settings().await?;
        let redirects = if settings.redirect == RedirectPolicy::Off {
            0
        } else {
            settings.max_redirects_per_message
        };
        let mut extensions = rp_sieve::Extensions::ALL;
        if !settings.vacation {
            extensions = extensions.without("vacation").without("vacation-seconds");
        }
        Ok(ServiceInfo {
            enabled: settings.manage_sieve,
            extensions: names(extensions),
            max_redirects: redirects,
        })
    }

    async fn authenticate(&self, login: &str, password: String) -> anyhow::Result<Option<Account>> {
        Ok(self.mail.authenticate(login, password).await?)
    }

    async fn account_info(&self, account: &Account) -> anyhow::Result<AccountInfo> {
        let policy = self.policy(account).await?;
        Ok(AccountInfo {
            login: account.login.clone(),
            service: policy.managesieve,
            filters: policy.enabled,
            extensions: names(policy.extensions),
            max_redirects: policy.redirects_per_message(),
        })
    }

    async fn list_scripts(&self, account: &Account) -> anyhow::Result<Vec<ScriptEntry>> {
        Ok(self
            .mail
            .scripts(account)
            .await?
            .into_iter()
            .map(|meta| ScriptEntry {
                name: meta.name,
                active: meta.is_active,
            })
            .collect())
    }

    async fn get_script(&self, account: &Account, name: &str) -> anyhow::Result<Option<String>> {
        Ok(self
            .mail
            .script_by_name(account, name)
            .await?
            .map(|script| script.content))
    }

    async fn put_script(
        &self,
        account: &Account,
        name: &str,
        content: String,
    ) -> Outcome<Vec<Diag>> {
        if let Some(refusal) = self.suspended(account).await? {
            return Ok(Err(refusal));
        }
        let id = self.id_of(account, name).await?;
        let put = PutScript {
            id,
            name: id.is_none().then(|| name.to_owned()),
            content: Some(content),
            activate: false,
        };
        match self.mail.put_script(account, put).await? {
            Ok((_, warnings)) => Ok(Ok(diags(&warnings))),
            Err(refusal) => Ok(Err(self.refusal(account, refusal).await?)),
        }
    }

    async fn check_script(
        &self,
        account: &Account,
        content: &str,
    ) -> anyhow::Result<Result<Vec<Diag>, Vec<Diag>>> {
        Ok(match self.mail.check_script(account, content).await? {
            Ok(warnings) => Ok(diags(&warnings)),
            Err(errors) => Err(diags(&errors)),
        })
    }

    async fn have_space(&self, account: &Account, name: &str, size: u64) -> Outcome<()> {
        match self.mail.script_space(account, name, size).await? {
            Ok(()) => Ok(Ok(())),
            Err(refusal) => Ok(Err(self.refusal(account, refusal).await?)),
        }
    }

    async fn set_active(&self, account: &Account, name: Option<&str>) -> Outcome<()> {
        if let Some(refusal) = self.suspended(account).await? {
            return Ok(Err(refusal));
        }
        let id = match name {
            None => None,
            Some(name) => match self.id_of(account, name).await? {
                Some(id) => Some(id),
                None => return Ok(Err(Refusal::NotFound)),
            },
        };
        match self.mail.activate_script(account, id).await? {
            Ok(()) => Ok(Ok(())),
            Err(refusal) => Ok(Err(self.refusal(account, refusal).await?)),
        }
    }

    async fn rename_script(&self, account: &Account, old: &str, new: &str) -> Outcome<()> {
        if let Some(refusal) = self.suspended(account).await? {
            return Ok(Err(refusal));
        }
        let Some(id) = self.id_of(account, old).await? else {
            return Ok(Err(Refusal::NotFound));
        };
        match self.mail.rename_script(account, id, new).await? {
            Ok(_) => Ok(Ok(())),
            Err(refusal) => Ok(Err(self.refusal(account, refusal).await?)),
        }
    }

    async fn delete_script(&self, account: &Account, name: &str) -> Outcome<()> {
        if let Some(refusal) = self.suspended(account).await? {
            return Ok(Err(refusal));
        }
        let Some(id) = self.id_of(account, name).await? else {
            return Ok(Err(Refusal::NotFound));
        };
        match self.mail.delete_script(account, id).await? {
            Ok(()) => Ok(Ok(())),
            Err(refusal) => Ok(Err(self.refusal(account, refusal).await?)),
        }
    }
}
