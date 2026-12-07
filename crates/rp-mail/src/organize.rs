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
use rp_store::{
    ConditionalFlags, CountsWanted, Mailbox, MailboxCounts, MailboxListing, MessageRow, NewMailbox,
    StoreError, UnsentDestroy, UnsentEmail,
};
use unicode_normalization::char::is_public_assigned;
use unicode_normalization::is_nfc;

/// Longest name of one folder, in characters; announced to JMAP clients.
pub const MAX_MAILBOX_NAME: usize = 255;

fn refused(why: Refusal) -> MailError {
    MailError::Store(StoreError::Refused(why))
}

/// A new name for one folder, from IMAP, JMAP or a mail filter: at most
/// [`MAX_MAILBOX_NAME`] characters, and Net-Unicode (RFC 5198), since
/// RFC 9051 5.1 has the server prohibit creating any other name and
/// RFC 8621 2 asks the same of JMAP names. That is: only characters
/// [`name_char`] allows, no byte order mark in front, and Normalization
/// Form C.
///
/// A name not in NFC is refused rather than normalized: a server that
/// normalizes must also accept the original name in every command, and
/// answer SELECT of it with OLDNAME (RFC 9051 5.1 and 6.3.2). Names stored
/// before this rule stay as they are and are looked up exactly, so such a
/// folder can still be opened, and renamed to an NFC name.
fn check_name(name: &str) -> Result<()> {
    if name.chars().count() > MAX_MAILBOX_NAME
        || !name.chars().all(name_char)
        || name.starts_with('\u{feff}')
        || !is_nfc(name)
    {
        return Err(refused(Refusal::InvalidName));
    }
    Ok(())
}

/// A character a new name may hold. Not a control character
/// (`char::is_control` is exactly C0, DEL and C1) nor a line or paragraph
/// separator: RFC 5198 2 bans them from Net-Unicode, and RFC 6855 3 names
/// them all for mailbox names. And assigned in the Unicode version of the
/// NFC tables, as RFC 5198 2 asks (`is_public_assigned` and `is_nfc` share
/// those tables): only text of assigned characters is sure to stay in NFC
/// under later versions (RFC 5198 4), so a name taken now is still taken,
/// also as a parent in `segments`, after an update. Noncharacters are never
/// assigned. Private-use characters are, and RFC 5198 4 only says to avoid
/// them. A character newer than the tables is refused until
/// `unicode-normalization` is updated.
fn name_char(c: char) -> bool {
    let private_use = matches!(
        c,
        '\u{e000}'..='\u{f8ff}' | '\u{f0000}'..='\u{ffffd}' | '\u{100000}'..='\u{10fffd}'
    );
    !c.is_control()
        && !matches!(c, '\u{2028}' | '\u{2029}')
        && (is_public_assigned(c) || private_use)
}

/// The segments of an IMAP path. A trailing delimiter only says the client
/// means to create children later (RFC 3501 §6.3.3), so it is dropped.
/// Every segment is checked, those of existing parents too: the IMAP name
/// is the whole path, and the delimiter never composes with a neighbour,
/// so the path is in NFC exactly when each segment is.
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

/// Whether the rule takes every level of `path`, as `create_mailbox_path`
/// checks it: a mail filter asks before it plans a `:create`.
pub(crate) fn valid_path(path: &str) -> bool {
    segments(&canonical(path)).is_ok()
}

fn owned(parts: Vec<&str>) -> Vec<String> {
    parts.into_iter().map(str::to_owned).collect()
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
    /// IMAP's LIST and LSUB: the mailboxes, the subscribed names without
    /// one (see `Store::lost_subscriptions`) and the counts in `wanted` of
    /// the mailboxes `counted` picks, read at one moment.
    pub async fn mailbox_listing(
        &self,
        account: AccountId,
        wanted: CountsWanted,
        counted: &(dyn Fn(&Mailbox) -> bool + Sync),
    ) -> Result<MailboxListing> {
        Ok(self.store.mailbox_listing(account, wanted, counted).await?)
    }

    /// IMAP's SUBSCRIBE and UNSUBSCRIBE (see `Store::set_subscription`):
    /// false only for SUBSCRIBE of a name that is neither a mailbox nor
    /// subscribed already.
    pub async fn set_subscription(
        &self,
        account: AccountId,
        path: &str,
        subscribed: bool,
    ) -> Result<bool> {
        let done = self
            .store
            .set_subscription(account, canonical(path), subscribed)
            .await?;
        self.changed(account);
        Ok(done)
    }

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

    /// The lowest modseq at which any of `uids` left the mailbox; `None`
    /// if not known. See [`rp_store::Store::first_removal`].
    pub async fn first_removal(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        uids: Vec<Uid>,
    ) -> Result<Option<Seq>> {
        Ok(self.store.first_removal(account, mailbox, uids).await?)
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

    /// The mailbox and the counts in `wanted`, as one state.
    pub async fn mailbox_counts(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        wanted: CountsWanted,
    ) -> Result<(Mailbox, MailboxCounts)> {
        Ok(self.store.mailbox_counts(account, mailbox, wanted).await?)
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

    /// Undoes the storing of an email that a send then failed to submit:
    /// destroys it only while it is still exactly as `expected` says, no
    /// submission is recorded for it and it has no mark of a send
    /// ([`Mail::begin_sending`]), so that a copy another session moved,
    /// changed, sent, is sending or may have sent in the meantime is kept.
    ///
    /// This relies on every sender writing a mark. A node from before
    /// marks sends without one, and nothing here can see that: its only
    /// caller is MCP's `send_email`, and MCP must stay off until no such
    /// node runs (docs/mcp.md section 3).
    pub async fn destroy_unsent_email(
        &self,
        account: AccountId,
        email: EmailId,
        expected: UnsentEmail,
    ) -> Result<UnsentDestroy> {
        let outcome = self
            .store
            .destroy_unsent_email(account, email, expected)
            .await?;
        if outcome == UnsentDestroy::Destroyed {
            self.changed(account);
        }
        Ok(outcome)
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

    /// IMAP CREATE: creates the folder at `path` and any missing parents,
    /// all of them or none.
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
        let path = owned(segments(&canonical(path))?);
        let created = self
            .store
            .create_mailbox_path(account, path, subscribed)
            .await?;
        self.changed(account);
        Ok(created)
    }

    /// JMAP `Mailbox/set` update, and IMAP SUBSCRIBE.
    pub async fn update_mailbox(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        mut change: MailboxChange,
    ) -> Result<Mailbox> {
        if let Some(name) = &change.name
            && let Err(error) = check_name(name)
        {
            // The folder's own name, kept from before the rule, is no new
            // name: a client may send it back with a move or a subscription
            // change, as the whole object rather than what changed, and
            // RFC 8620 5.3 has the server process both the same. Left out,
            // it is never written, even if a rename got in first.
            let mailboxes = self.store.mailboxes(account).await?;
            if !mailboxes
                .iter()
                .any(|m| m.id == mailbox && m.leaf() == name)
            {
                return Err(error);
            }
            change.name = None;
        }
        let updated = self.store.update_mailbox(account, mailbox, change).await?;
        self.changed(account);
        Ok(updated)
    }

    /// IMAP RENAME: the folder and everything under it get the new path.
    /// Missing parents of the new path are created in the same change, so
    /// a refusal leaves none behind.
    pub async fn rename_mailbox_path(
        &self,
        account: AccountId,
        from: &str,
        to: &str,
    ) -> Result<Mailbox> {
        let to = owned(segments(&canonical(to))?);
        let renamed = self
            .store
            .rename_mailbox_path(account, canonical(from), to)
            .await?;
        self.changed(account);
        Ok(renamed)
    }

    /// IMAP RENAME of INBOX (RFC 3501 6.3.5): a new folder at `to` takes
    /// every message of the inbox, which stays. The folder, its missing
    /// parents and the move are one change. Folders it creates are not
    /// subscribed.
    pub async fn rename_inbox(&self, account: AccountId, to: &str) -> Result<Mailbox> {
        let to = owned(segments(&canonical(to))?);
        let inbox = self
            .store
            .mailbox_by_name(account, "INBOX")
            .await?
            .ok_or_else(|| refused(Refusal::NoMailbox))?;
        let created = self
            .store
            .create_mailbox_from(account, to, inbox.id)
            .await?;
        self.changed(account);
        Ok(created)
    }

    /// IMAP DELETE of the folder at `path`, looked up under the account's
    /// lock: emails only in it are destroyed and the others just leave it;
    /// a subscribed folder leaves its name subscribed (RFC 9051 6.3.7).
    /// Returns the id of the folder deleted.
    pub async fn delete_mailbox_path(&self, account: AccountId, path: &str) -> Result<MailboxId> {
        let deleted = self
            .store
            .destroy_mailbox_path(account, canonical(path))
            .await?;
        self.changed(account);
        Ok(deleted)
    }

    /// With `remove_emails`, emails only in this mailbox are destroyed and
    /// the others just leave it; without, a mailbox with email is refused.
    /// The subscription goes with the mailbox (JMAP).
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

    #[test]
    fn names_must_be_net_unicode() {
        let refusal = |path: &str| segments(path).err().and_then(|e| e.refusal());
        for bad in [
            // Not in NFC: "é" as "e" and a combining acute accent, alone,
            // under a parent and as a parent; a Hangul syllable as its
            // three letters; the ohm sign, whose NFC is the Greek omega.
            "Cafe\u{301}",
            "Work/Cafe\u{301}",
            "Cafe\u{301}/Work",
            "\u{1112}\u{1161}\u{11ab}",
            "\u{2126}",
            // Control characters: C0, DEL and C1 (NEL among them).
            "a\u{0}",
            "\u{1}x",
            "x\u{1f}",
            "x\u{7f}",
            "\u{80}",
            "x\u{85}y",
            "x\u{9f}",
            // A byte order mark in front of a name.
            "\u{feff}x",
            "Work/\u{feff}x",
            // The line and paragraph separators.
            "x\u{2028}",
            "\u{2029}y",
            "Work/a\u{2028}b",
            // Code points the tables do not assign: reserved ones, in the
            // BMP and in plane 14, and noncharacters, which never will be.
            "u\u{378}",
            "y\u{e0080}",
            "x\u{ffff}",
            "\u{fdd0}",
            "x\u{10ffff}",
            "\u{378}/Work",
        ] {
            assert_eq!(refusal(bad), Some(Refusal::InvalidName), "{bad:?}");
        }
        for good in [
            "Caf\u{e9}",
            "A\u{f1}o/Gr\u{f6}\u{df}e",
            "\u{65e5}\u{672c}\u{8a9e}",
            "\u{d55c}",
            "\u{3a9}",
            // A combining mark with nothing to compose with is NFC.
            "x\u{301}",
            "\u{1f600} & co",
            // Just past C1, and a byte order mark that is not in front.
            "a\u{a0}b",
            "x\u{feff}",
            // Emoji joined by ZWJ, and one with a variation selector.
            "\u{1f469}\u{200d}\u{1f4bb}",
            "\u{2764}\u{fe0f}",
            // Private use is assigned, and RFC 5198 only says to avoid it.
            "\u{e000}",
            "x\u{f8ff}",
            "\u{f0000}\u{10fffd}",
        ] {
            assert!(segments(good).is_ok(), "{good:?}");
        }
    }
}
