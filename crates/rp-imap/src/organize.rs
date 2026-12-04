//! Folder and placement commands: LIST/LSUB, CREATE, DELETE, RENAME,
//! SUBSCRIBE, and COPY/MOVE with UIDPLUS answers.

use crate::{DELIMITER, Session, wildcard_match};
use rp_imap_wire::{NumSet, encode};
use rp_mail::MailboxChange;

/// UIDPLUS sets for `(source, destination)` pairs, in the same order.
/// Runs that are consecutive on both sides collapse into ranges.
pub(crate) fn uid_sets(pairs: &[(u32, u32)]) -> (String, String) {
    /// First and last of a run on each side.
    struct Run {
        src: (u32, u32),
        dst: (u32, u32),
    }
    let mut runs: Vec<Run> = Vec::new();
    for &(src, dst) in pairs {
        match runs.last_mut() {
            Some(run)
                if run.src.1.checked_add(1) == Some(src)
                    && run.dst.1.checked_add(1) == Some(dst) =>
            {
                run.src.1 = src;
                run.dst.1 = dst;
            }
            _ => runs.push(Run {
                src: (src, src),
                dst: (dst, dst),
            }),
        }
    }
    let render = |(first, last): (u32, u32)| {
        if first == last {
            first.to_string()
        } else {
            format!("{first}:{last}")
        }
    };
    let from: Vec<String> = runs.iter().map(|run| render(run.src)).collect();
    let to: Vec<String> = runs.iter().map(|run| render(run.dst)).collect();
    (from.join(","), to.join(","))
}

fn special_use(role: Option<&str>) -> &'static str {
    match role {
        Some("archive") => " \\Archive",
        Some("drafts") => " \\Drafts",
        Some("junk") => " \\Junk",
        Some("sent") => " \\Sent",
        Some("trash") => " \\Trash",
        _ => "",
    }
}

/// INBOX matches case-insensitively, also as the first level of a pattern.
fn canonical_pattern(pattern: &str) -> String {
    match pattern.get(..5) {
        Some(head)
            if head.eq_ignore_ascii_case("INBOX")
                && (pattern.len() == 5 || pattern[5..].starts_with(DELIMITER)) =>
        {
            format!("INBOX{}", &pattern[5..])
        }
        _ => pattern.to_owned(),
    }
}

impl Session {
    pub(crate) async fn list(
        &mut self,
        tag: String,
        reference: String,
        pattern: String,
        lsub: bool,
    ) -> anyhow::Result<()> {
        let command = if lsub { "LSUB" } else { "LIST" };
        if pattern.is_empty() && !lsub {
            self.line(&format!("* LIST (\\Noselect) \"{DELIMITER}\" \"\""))
                .await?;
            return self.ok(&tag, "LIST").await;
        }
        let account = self.account()?;
        let full = canonical_pattern(&format!("{reference}{pattern}"));
        let mailboxes = self.mail.mailboxes(account.id).await?;
        for mailbox in &mailboxes {
            if (lsub && !mailbox.subscribed)
                || !wildcard_match(full.as_bytes(), mailbox.name.as_bytes())
            {
                continue;
            }
            let children = if mailboxes.iter().any(|m| m.parent_id == Some(mailbox.id)) {
                "\\HasChildren"
            } else {
                "\\HasNoChildren"
            };
            let special = special_use(mailbox.role.as_deref());
            let mut out =
                format!("* {command} ({children}{special}) \"{DELIMITER}\" ").into_bytes();
            encode::mailbox(&mut out, &mailbox.name);
            out.extend_from_slice(b"\r\n");
            self.send(&out).await?;
        }
        if lsub && full.contains('%') {
            // RFC 3501 6.3.9, for patterns with `%` only: a name that
            // matches the pattern, is not subscribed itself and has a
            // subscribed mailbox under it that the pattern does not reach
            // (`%` stops at the delimiter) is listed too, as `\Noselect`.
            let mut parents = std::collections::BTreeSet::new();
            for mailbox in mailboxes.iter().filter(|m| m.subscribed) {
                if wildcard_match(full.as_bytes(), mailbox.name.as_bytes()) {
                    continue;
                }
                for (at, _) in mailbox.name.match_indices(DELIMITER) {
                    let parent = &mailbox.name[..at];
                    let subscribed = mailboxes.iter().any(|m| m.subscribed && m.name == parent);
                    if !subscribed && wildcard_match(full.as_bytes(), parent.as_bytes()) {
                        parents.insert(parent);
                    }
                }
            }
            for parent in parents {
                let mut out = format!("* LSUB (\\Noselect) \"{DELIMITER}\" ").into_bytes();
                encode::mailbox(&mut out, parent);
                out.extend_from_slice(b"\r\n");
                self.send(&out).await?;
            }
        }
        self.ok(&tag, command).await
    }

    pub(crate) async fn create(&mut self, tag: String, name: String) -> anyhow::Result<()> {
        let account = self.account()?;
        // Not subscribed: RFC 3501 leaves the subscription list to SUBSCRIBE,
        // and clients that use it subscribe to what they create.
        match self
            .mail
            .create_mailbox_path(account.id, &name, false)
            .await
        {
            Ok(_) => self.ok(&tag, "CREATE").await,
            Err(error) => self.refused(&tag, error).await,
        }
    }

    /// Messages only in the deleted mailbox are deleted with it; those also
    /// in other mailboxes stay there.
    pub(crate) async fn delete(&mut self, tag: String, name: String) -> anyhow::Result<()> {
        let account = self.account()?;
        let Some(mailbox) = self.mail.mailbox_by_path(account.id, &name).await? else {
            return self
                .line(&format!("{tag} NO [NONEXISTENT] no such mailbox"))
                .await;
        };
        match self
            .mail
            .destroy_mailbox(account.id, mailbox.id, true)
            .await
        {
            Ok(()) => {
                if self
                    .selected
                    .as_ref()
                    .is_some_and(|s| s.mailbox.id == mailbox.id)
                {
                    self.selected = None;
                }
                self.ok(&tag, "DELETE").await
            }
            Err(error) => self.refused(&tag, error).await,
        }
    }

    pub(crate) async fn rename(
        &mut self,
        tag: String,
        from: String,
        to: String,
    ) -> anyhow::Result<()> {
        let account = self.account()?;
        if from.eq_ignore_ascii_case("INBOX") {
            return self.rename_inbox(tag, to).await;
        }
        match self.mail.rename_mailbox_path(account.id, &from, &to).await {
            Ok(_) => self.ok(&tag, "RENAME").await,
            Err(error) => self.refused(&tag, error).await,
        }
    }

    /// RENAME of INBOX (RFC 3501 6.3.5): INBOX stays, with the folders
    /// under it, and its messages move to a new mailbox with the name
    /// given.
    async fn rename_inbox(&mut self, tag: String, to: String) -> anyhow::Result<()> {
        let account = self.account()?;
        let Some(inbox) = self.mail.mailbox_by_path(account.id, "INBOX").await? else {
            return self
                .line(&format!("{tag} NO [NONEXISTENT] no such mailbox"))
                .await;
        };
        let target = match self.mail.create_mailbox_path(account.id, &to, false).await {
            Ok(target) => target,
            Err(error) => return self.refused(&tag, error).await,
        };
        let uids: Vec<u32> = self
            .mail
            .messages(account.id, inbox.id)
            .await?
            .iter()
            .map(|row| row.uid)
            .collect();
        if !uids.is_empty()
            && let Err(error) = self
                .mail
                .move_messages(account.id, inbox.id, uids, target.id)
                .await
        {
            // The move is one transaction, so nothing moved: take the new
            // mailbox away again, or the same RENAME could not be retried.
            // It is removed only while still empty.
            if let Err(undo) = self
                .mail
                .destroy_mailbox(account.id, target.id, false)
                .await
            {
                tracing::warn!(%undo, "could not remove the mailbox of a failed RENAME INBOX");
            }
            return self.refused(&tag, error).await;
        }
        // If INBOX is the selected mailbox, its messages just left it.
        self.sync().await?;
        self.ok(&tag, "RENAME").await
    }

    pub(crate) async fn subscribe(
        &mut self,
        tag: String,
        name: String,
        subscribe: bool,
    ) -> anyhow::Result<()> {
        let account = self.account()?;
        let what = if subscribe {
            "SUBSCRIBE"
        } else {
            "UNSUBSCRIBE"
        };
        // RFC 3501 lets the server insist that the mailbox exists.
        let Some(mailbox) = self.mail.mailbox_by_path(account.id, &name).await? else {
            return self
                .line(&format!("{tag} NO [NONEXISTENT] no such mailbox"))
                .await;
        };
        let change = MailboxChange {
            subscribed: Some(subscribe),
            ..MailboxChange::default()
        };
        match self
            .mail
            .update_mailbox(account.id, mailbox.id, change)
            .await
        {
            Ok(_) => self.ok(&tag, what).await,
            Err(error) => self.refused(&tag, error).await,
        }
    }

    /// COPY, or with `moving` MOVE (RFC 6851). Both answer COPYUID
    /// (RFC 4315): COPY in its tagged OK, MOVE untagged before the
    /// EXPUNGEs, as RFC 6851 asks.
    pub(crate) async fn copy(
        &mut self,
        tag: String,
        set: NumSet,
        name: String,
        uid: bool,
        moving: bool,
    ) -> anyhow::Result<()> {
        let account = self.account()?;
        let command = if moving { "MOVE" } else { "COPY" };
        let Some(selected) = self.selected.as_ref() else {
            return self.no_selected(&tag).await;
        };
        if moving && selected.read_only {
            return self.line(&format!("{tag} NO mailbox is read-only")).await;
        }
        let source = selected.mailbox.id;
        let uids: Vec<u32> = selected
            .matching(&set, uid)
            .into_iter()
            .map(|i| selected.rows[i].uid)
            .collect();
        let Some(target) = self.mail.mailbox_by_path(account.id, &name).await? else {
            return self
                .line(&format!("{tag} NO [TRYCREATE] no such mailbox"))
                .await;
        };
        if uids.is_empty() {
            return self.ok(&tag, command).await;
        }
        let result = if moving {
            self.mail
                .move_messages(account.id, source, uids, target.id)
                .await
        } else {
            self.mail
                .copy_messages(account.id, source, uids, target.id)
                .await
        };
        let pairs = match result {
            Ok(pairs) => pairs,
            Err(error) => return self.refused(&tag, error).await,
        };
        if pairs.is_empty() {
            self.sync().await?;
            return self.ok(&tag, command).await;
        }
        let (from, to) = uid_sets(&pairs);
        let copyuid = format!("COPYUID {} {from} {to}", target.uidvalidity);
        if moving {
            self.line(&format!("* OK [{copyuid}] moved")).await?;
            self.sync().await?;
            self.ok(&tag, command).await
        } else {
            self.sync().await?;
            self.line(&format!("{tag} OK [{copyuid}] COPY completed"))
                .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uid_sets_collapse_parallel_runs() {
        let (from, to) = uid_sets(&[(1, 10), (2, 11), (3, 12), (7, 13), (8, 20)]);
        assert_eq!(from, "1:3,7,8");
        assert_eq!(to, "10:12,13,20");
        assert_eq!(uid_sets(&[(5, 1)]), ("5".into(), "1".into()));
    }

    #[test]
    fn inbox_pattern_ignores_case() {
        assert_eq!(canonical_pattern("inbox"), "INBOX");
        assert_eq!(canonical_pattern("Inbox/%"), "INBOX/%");
        assert_eq!(canonical_pattern("Inboxes"), "Inboxes");
        assert_eq!(canonical_pattern("*"), "*");
    }
}
