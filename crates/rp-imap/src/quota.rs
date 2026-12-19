//! QUOTA (RFC 9208): GETQUOTA, GETQUOTAROOT and SETQUOTA, with the one
//! resource the server keeps, STORAGE (docs/quota.md 4).
//!
//! Rules:
//!
//! 1. Nothing about quotas is told before authentication (RFC 9208 8):
//!    the three commands are refused like any other that needs a login.
//! 2. An account has one quota root, `""`, over every mailbox, and only
//!    when it has a limit. An unlimited account has no root: GETQUOTAROOT
//!    names none and GETQUOTA `""` is NO, as is GETQUOTA of any other name.
//! 3. STORAGE is in units of 1024 octets: usage rounds up and the limit
//!    down, so the room a client reads is never more than there is.
//! 4. Usage and limit come from one `Mail::quota` call per command, one
//!    row at one moment (docs/quota.md 1, rule 9).
//! 5. SETQUOTA is NO [NOPERM]: limits are an administrator's (no QUOTASET).

use crate::Session;
use rp_imap_wire::encode;
use rp_mail::Quota;

/// The name of the account's one quota root.
const ROOT: &str = "";

/// Octets as STORAGE usage: 1024-octet units, rounded up.
fn used_units(octets: u64) -> u64 {
    octets.div_ceil(1024)
}

/// Octets as a STORAGE limit: 1024-octet units, rounded down.
fn limit_units(octets: u64) -> u64 {
    octets / 1024
}

/// The `* QUOTA` line of the account's root, with its CRLF; `None` for an
/// unlimited account, which has no root.
fn quota_line(quota: Quota) -> Option<String> {
    let limit = quota.limit?;
    Some(format!(
        "* QUOTA \"\" (STORAGE {} {})\r\n",
        used_units(quota.used),
        limit_units(limit)
    ))
}

impl Session {
    pub(crate) async fn get_quota(&mut self, tag: String, root: String) -> anyhow::Result<()> {
        let account = self.account()?;
        let line = if root == ROOT {
            quota_line(self.mail.quota(account.id).await?)
        } else {
            None
        };
        match line {
            Some(line) => {
                self.send(line.as_bytes()).await?;
                self.ok(&tag, "GETQUOTA").await
            }
            None => {
                self.line(&format!("{tag} NO [NONEXISTENT] no such quota root"))
                    .await
            }
        }
    }

    /// The mailbox need not exist (RFC 9208 4.1.2): its root is the one it
    /// would have.
    pub(crate) async fn get_quota_root(
        &mut self,
        tag: String,
        mailbox: String,
    ) -> anyhow::Result<()> {
        let account = self.account()?;
        let quota = self.mail.quota(account.id).await?;
        let line = quota_line(quota);
        let mut out = b"* QUOTAROOT ".to_vec();
        encode::mailbox(&mut out, &mailbox, self.rev2);
        if line.is_some() {
            out.extend_from_slice(b" ");
            encode::string(&mut out, ROOT);
        }
        out.extend_from_slice(b"\r\n");
        if let Some(line) = line {
            out.extend_from_slice(line.as_bytes());
        }
        self.send(&out).await?;
        self.ok(&tag, "GETQUOTAROOT").await
    }

    pub(crate) async fn set_quota(&mut self, tag: String) -> anyhow::Result<()> {
        self.line(&format!(
            "{tag} NO [NOPERM] quotas are set by the administrator"
        ))
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_rounds_up_and_the_limit_down() {
        assert_eq!(used_units(0), 0);
        assert_eq!(used_units(1), 1);
        assert_eq!(used_units(1024), 1);
        assert_eq!(used_units(1025), 2);
        assert_eq!(used_units(u64::MAX), u64::MAX / 1024 + 1);
        assert_eq!(limit_units(0), 0);
        assert_eq!(limit_units(1023), 0);
        assert_eq!(limit_units(1024), 1);
        assert_eq!(limit_units(2047), 1);
        assert_eq!(limit_units(u64::MAX), u64::MAX / 1024);
    }

    #[test]
    fn only_a_limited_account_has_a_root() {
        let limited = Quota {
            used: 1,
            limit: Some(1023),
        };
        assert_eq!(
            quota_line(limited).as_deref(),
            Some("* QUOTA \"\" (STORAGE 1 0)\r\n")
        );
        let unlimited = Quota {
            used: 5000,
            limit: None,
        };
        assert_eq!(quota_line(unlimited), None);
    }
}
