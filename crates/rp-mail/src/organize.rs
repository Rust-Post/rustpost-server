//! Organizing mail: copy, move, delete, folders and keywords.
//!
//! Folder names: `Mailbox::name` is the full path joined with
//! [`DELIMITER`], which is exactly what IMAP shows; JMAP shows the last
//! segment (`Mailbox::leaf`) and the parent's id. The store keeps the two in
//! step: a rename or move rewrites every descendant's path in the same
//! transaction. IMAP takes paths, so it goes through the `*_path` methods,
//! which create missing parents the way RFC 3501 suggests.

use crate::{DELIMITER, EmailChange, FlagUpdate, Mail, MailError, MailboxChange, Refusal, Result};
use rp_core::{AccountId, EmailId, MailboxId, Seq, Uid};
use rp_store::{ConditionalFlags, Mailbox, MessageRow, NewMailbox, StoreError};

/// Longest name of one folder, in characters; announced to JMAP clients.
pub const MAX_MAILBOX_NAME: usize = 255;

fn refused(why: Refusal) -> MailError {
    MailError::Store(StoreError::Refused(why))
}

fn check_name(name: &str) -> Result<()> {
    if name.chars().count() > MAX_MAILBOX_NAME {
        return Err(refused(Refusal::InvalidName));
    }
    Ok(())
}

/// The segments of an IMAP path. A trailing delimiter only says the client
/// means to create children later (RFC 3501 §6.3.3), so it is dropped.
fn segments(path: &str) -> Result<Vec<&str>> {
    let path = path.strip_suffix(DELIMITER).unwrap_or(path);
    let parts: Vec<&str> = path.split(DELIMITER).collect();
    if parts.iter().any(|p| p.is_empty()) {
        return Err(refused(Refusal::InvalidName));
    }
    for part in &parts {
        check_name(part)?;
    }
    Ok(parts)
}

/// INBOX is case-insensitive at the top of the tree, wherever it appears.
fn canonical(path: &str) -> String {
    match path.split_once(DELIMITER) {
        Some((first, rest)) if first.eq_ignore_ascii_case("INBOX") => {
            format!("INBOX{DELIMITER}{rest}")
        }
        None if path.eq_ignore_ascii_case("INBOX") => "INBOX".to_owned(),
        _ => path.to_owned(),
    }
}

impl Mail {
    /// Looks a mailbox up by its IMAP path.
    pub async fn mailbox_by_path(&self, account: AccountId, path: &str) -> Result<Option<Mailbox>> {
        Ok(self
            .store
            .mailbox_by_name(account, &canonical(path))
            .await?)
    }

    /// IMAP STORE: system flags, `\Deleted` and keywords at once.
    pub async fn update_flags(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        uids: Vec<Uid>,
        change: FlagUpdate,
    ) -> Result<Vec<MessageRow>> {
        let changed = self
            .store
            .update_flags(account, mailbox, uids, change)
            .await?;
        if !changed.is_empty() {
            self.changed(account);
        }
        Ok(changed)
    }

    /// IMAP STORE UNCHANGEDSINCE (RFC 7162): only messages whose modseq is
    /// at most `unchanged_since` change.
    pub async fn update_flags_unchanged_since(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        uids: Vec<Uid>,
        change: FlagUpdate,
        unchanged_since: Seq,
    ) -> Result<ConditionalFlags> {
        let result = self
            .store
            .update_flags_unchanged_since(account, mailbox, uids, change, unchanged_since)
            .await?;
        if !result.changed.is_empty() {
            self.changed(account);
        }
        Ok(result)
    }

    /// UIDs that left the mailbox after `since`; `None` if not known.
    pub async fn vanished(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        since: Seq,
    ) -> Result<Option<Vec<Uid>>> {
        Ok(self.store.vanished(account, mailbox, since).await?)
    }

    /// Claims the mailbox's recent messages up to `through` for one IMAP
    /// session; see [`rp_store::Store::claim_recent`].
    pub async fn claim_recent(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        through: Uid,
    ) -> Result<Option<Uid>> {
        Ok(self.store.claim_recent(account, mailbox, through).await?)
    }

    /// The lowest UID still recent, claiming nothing.
    pub async fn recent_from(&self, account: AccountId, mailbox: MailboxId) -> Result<Uid> {
        Ok(self.store.recent_from(account, mailbox).await?)
    }

    /// The mailbox and how many of its messages are still recent, as one
    /// state.
    pub async fn mailbox_recent(
        &self,
        account: AccountId,
        mailbox: MailboxId,
    ) -> Result<(Mailbox, u32)> {
        Ok(self.store.mailbox_recent(account, mailbox).await?)
    }

    /// Returns `(source uid, new uid)` pairs, for COPYUID.
    pub async fn copy_messages(
        &self,
        account: AccountId,
        from: MailboxId,
        uids: Vec<Uid>,
        to: MailboxId,
    ) -> Result<Vec<(Uid, Uid)>> {
        let pairs = self.store.copy_messages(account, from, uids, to).await?;
        if !pairs.is_empty() {
            self.changed(account);
        }
        Ok(pairs)
    }

    /// Moves keeping each email's id; returns pairs as `copy_messages` does.
    pub async fn move_messages(
        &self,
        account: AccountId,
        from: MailboxId,
        uids: Vec<Uid>,
        to: MailboxId,
    ) -> Result<Vec<(Uid, Uid)>> {
        let pairs = self.store.move_messages(account, from, uids, to).await?;
        if !pairs.is_empty() {
            self.changed(account);
        }
        Ok(pairs)
    }

    /// JMAP `Email/set` update: keywords and mailboxes, all or nothing.
    pub async fn update_email(
        &self,
        account: AccountId,
        email: EmailId,
        change: EmailChange,
    ) -> Result<bool> {
        let changed = self.store.update_email(account, email, change).await?;
        if changed {
            self.changed(account);
        }
        Ok(changed)
    }

    /// Deletes emails for good, from every mailbox. Returns those that
    /// existed.
    pub async fn destroy_emails(
        &self,
        account: AccountId,
        emails: Vec<EmailId>,
    ) -> Result<Vec<EmailId>> {
        let destroyed = self.store.destroy_emails(account, emails).await?;
        if !destroyed.is_empty() {
            self.changed(account);
        }
        Ok(destroyed)
    }

    /// Creates one folder under `parent`, or at the top level.
    pub async fn create_mailbox(
        &self,
        account: AccountId,
        parent: Option<MailboxId>,
        name: &str,
        subscribed: bool,
    ) -> Result<Mailbox> {
        check_name(name)?;
        let mailbox = self
            .store
            .create_mailbox(
                account,
                NewMailbox {
                    parent_id: parent,
                    name: name.to_owned(),
                    subscribed,
                },
            )
            .await?;
        self.changed(account);
        Ok(mailbox)
    }

    /// IMAP CREATE: creates the folder at `path` and any missing parents.
    /// Fails with [`Refusal::NameTaken`] if the folder itself exists.
    /// `subscribed` is for every folder this creates: an IMAP client
    /// subscribes to what it wants listed, while a folder made for the user
    /// (by a mail filter) should show up in every client.
    pub async fn create_mailbox_path(
        &self,
        account: AccountId,
        path: &str,
        subscribed: bool,
    ) -> Result<Mailbox> {
        let path = canonical(path);
        let parts = segments(&path)?;
        let mut parent: Option<Mailbox> = None;
        for (i, part) in parts.iter().enumerate() {
            let prefix = parts[..=i].join(&DELIMITER.to_string());
            let last = i + 1 == parts.len();
            match self.store.mailbox_by_name(account, &prefix).await? {
                Some(_) if last => return Err(refused(Refusal::NameTaken)),
                Some(existing) => parent = Some(existing),
                None => {
                    let parent_id = parent.as_ref().map(|p| p.id);
                    let created = self
                        .create_mailbox(account, parent_id, part, subscribed)
                        .await?;
                    parent = Some(created);
                }
            }
        }
        parent.ok_or_else(|| refused(Refusal::InvalidName))
    }

    pub async fn update_mailbox(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        change: MailboxChange,
    ) -> Result<Mailbox> {
        if let Some(name) = &change.name {
            check_name(name)?;
        }
        let updated = self.store.update_mailbox(account, mailbox, change).await?;
        self.changed(account);
        Ok(updated)
    }

    /// IMAP RENAME: the folder and everything under it get the new path;
    /// missing parents of the new path are created first.
    pub async fn rename_mailbox_path(
        &self,
        account: AccountId,
        from: &str,
        to: &str,
    ) -> Result<Mailbox> {
        let (from, to) = (canonical(from), canonical(to));
        let source = self
            .store
            .mailbox_by_name(account, &from)
            .await?
            .ok_or_else(|| refused(Refusal::NoMailbox))?;
        let parts = segments(&to)?;
        if to.starts_with(&format!("{from}{DELIMITER}")) {
            // Checked before creating parents, which would be left behind.
            return Err(refused(Refusal::ParentCycle));
        }
        let (leaf, parents) = parts
            .split_last()
            .ok_or_else(|| refused(Refusal::InvalidName))?;
        let parent = if parents.is_empty() {
            None
        } else {
            let path = parents.join(&DELIMITER.to_string());
            match self.store.mailbox_by_name(account, &path).await? {
                Some(parent) => Some(parent.id),
                None => Some(self.create_mailbox_path(account, &path, false).await?.id),
            }
        };
        let change = MailboxChange {
            name: Some((*leaf).to_owned()),
            parent_id: Some(parent),
            subscribed: None,
        };
        self.update_mailbox(account, source.id, change).await
    }

    /// IMAP RENAME of INBOX (RFC 3501 6.3.5): a new folder at `to` takes
    /// every message of the inbox, which stays. The folder and the move
    /// are one change; missing parents of `to` are created first, and may
    /// stay if it fails. Folders it creates are not subscribed.
    pub async fn rename_inbox(&self, account: AccountId, to: &str) -> Result<Mailbox> {
        let to = canonical(to);
        let inbox = self
            .store
            .mailbox_by_name(account, "INBOX")
            .await?
            .ok_or_else(|| refused(Refusal::NoMailbox))?;
        let parts = segments(&to)?;
        let (leaf, parents) = parts
            .split_last()
            .ok_or_else(|| refused(Refusal::InvalidName))?;
        check_name(leaf)?;
        // The name the mailbox will have: `to` may end in the delimiter.
        let to = parts.join(&DELIMITER.to_string());
        if self.store.mailbox_by_name(account, &to).await?.is_some() {
            // Checked before creating parents, which would be left behind.
            return Err(refused(Refusal::NameTaken));
        }
        let parent_id = if parents.is_empty() {
            None
        } else {
            let path = parents.join(&DELIMITER.to_string());
            match self.store.mailbox_by_name(account, &path).await? {
                Some(parent) => Some(parent.id),
                None => Some(self.create_mailbox_path(account, &path, false).await?.id),
            }
        };
        let new = NewMailbox {
            parent_id,
            name: (*leaf).to_owned(),
            subscribed: false,
        };
        let created = self
            .store
            .create_mailbox_from(account, new, to, inbox.id)
            .await?;
        self.changed(account);
        Ok(created)
    }

    /// With `remove_emails`, emails only in this mailbox are destroyed and
    /// the others just leave it; without, a mailbox with email is refused.
    pub async fn destroy_mailbox(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        remove_emails: bool,
    ) -> Result<()> {
        self.store
            .destroy_mailbox(account, mailbox, remove_emails)
            .await?;
        self.changed(account);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_split_and_inbox_is_case_insensitive() {
        assert_eq!(segments("a/b/").unwrap(), vec!["a", "b"]);
        assert!(segments("a//b").is_err());
        assert!(segments("/a").is_err());
        assert!(segments(&"x".repeat(256)).is_err());
        assert_eq!(canonical("inbox"), "INBOX");
        assert_eq!(canonical("Inbox/Lists"), "INBOX/Lists");
        assert_eq!(canonical("Inboxes/x"), "Inboxes/x");
    }
}
