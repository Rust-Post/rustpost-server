//! Folder and placement commands: LIST/LSUB, CREATE, DELETE, RENAME,
//! SUBSCRIBE, and COPY/MOVE with UIDPLUS answers.

use crate::{DELIMITER, Session, StatusAnswer, wildcard_match};
use rp_imap_wire::{ListOptions, NumSet, encode};
use rp_mail::{Mailbox, MailboxChange};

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

/// A name an extended LIST can report: a mailbox, a subscribed name whose
/// mailbox was deleted, or a missing parent of one (which RECURSIVEMATCH
/// can list for its CHILDINFO).
struct Name<'a> {
    name: &'a str,
    mailbox: Option<&'a Mailbox>,
    subscribed: bool,
}

impl Name<'_> {
    fn special_use(&self) -> &'static str {
        special_use(self.mailbox.and_then(|m| m.role.as_deref())).trim_start()
    }
}

struct Names<'a> {
    all: Vec<Name<'a>>,
}

impl<'a> Names<'a> {
    fn new(mailboxes: &'a [Mailbox], lost: &'a [String]) -> Self {
        let mut all: Vec<Name<'a>> = mailboxes
            .iter()
            .map(|mailbox| Name {
                name: &mailbox.name,
                mailbox: Some(mailbox),
                subscribed: mailbox.subscribed,
            })
            .collect();
        for name in lost {
            all.push(Name {
                name,
                mailbox: None,
                subscribed: true,
            });
        }
        for name in lost {
            for (at, _) in name.match_indices(DELIMITER) {
                let parent = &name[..at];
                if !all.iter().any(|known| known.name == parent) {
                    all.push(Name {
                        name: parent,
                        mailbox: None,
                        subscribed: false,
                    });
                }
            }
        }
        Self { all }
    }
}

impl Session {
    pub(crate) async fn list(
        &mut self,
        tag: String,
        reference: String,
        patterns: Vec<String>,
        lsub: bool,
        extended: Option<ListOptions>,
    ) -> anyhow::Result<()> {
        if let Some(options) = extended {
            return self.list_extended(tag, reference, patterns, options).await;
        }
        let Some(pattern) = patterns.into_iter().next() else {
            return self.line(&format!("{tag} BAD no mailbox pattern")).await;
        };
        let command = if lsub { "LSUB" } else { "LIST" };
        if pattern.is_empty() && !lsub {
            self.line(&format!("* LIST (\\Noselect) \"{DELIMITER}\" \"\""))
                .await?;
            return self.ok(&tag, "LIST").await;
        }
        let account = self.account()?;
        let full = canonical_pattern(&format!("{reference}{pattern}"));
        // LSUB also lists names still subscribed after their mailbox went:
        // both read at one moment, so no name shows twice or not at all.
        let (mailboxes, lost) = if lsub {
            self.mail
                .mailboxes_and_lost_subscriptions(account.id)
                .await?
        } else {
            (self.mail.mailboxes(account.id).await?, Vec::new())
        };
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
        if !lsub {
            return self.ok(&tag, command).await;
        }
        for name in &lost {
            if wildcard_match(full.as_bytes(), name.as_bytes()) {
                let mut out = format!("* LSUB () \"{DELIMITER}\" ").into_bytes();
                encode::mailbox(&mut out, name);
                out.extend_from_slice(b"\r\n");
                self.send(&out).await?;
            }
        }
        if full.contains('%') {
            // RFC 3501 6.3.9, for patterns with `%` only: a name that
            // matches the pattern, is not subscribed itself and has a
            // subscribed name under it that the pattern does not reach
            // (`%` stops at the delimiter) is listed too, as `\Noselect`.
            let subscribed: Vec<&str> = mailboxes
                .iter()
                .filter(|m| m.subscribed)
                .map(|m| m.name.as_str())
                .chain(lost.iter().map(String::as_str))
                .collect();
            let mut parents = std::collections::BTreeSet::new();
            for name in &subscribed {
                if wildcard_match(full.as_bytes(), name.as_bytes()) {
                    continue;
                }
                for (at, _) in name.match_indices(DELIMITER) {
                    let parent = &name[..at];
                    if !subscribed.contains(&parent)
                        && wildcard_match(full.as_bytes(), parent.as_bytes())
                    {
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

    /// The extended LIST (RFC 5258), with the SPECIAL-USE options (RFC
    /// 6154) and LIST-STATUS (RFC 5819).
    async fn list_extended(
        &mut self,
        tag: String,
        reference: String,
        patterns: Vec<String>,
        options: ListOptions,
    ) -> anyhow::Result<()> {
        let account = self.account()?;
        // An empty pattern is not the delimiter request here; it matches
        // nothing (RFC 5258 section 3).
        let patterns: Vec<String> = patterns
            .iter()
            .filter(|pattern| !pattern.is_empty())
            .map(|pattern| canonical_pattern(&format!("{reference}{pattern}")))
            .collect();
        let matches = |name: &str| {
            patterns
                .iter()
                .any(|pattern| wildcard_match(pattern.as_bytes(), name.as_bytes()))
        };
        let (mailboxes, lost) = self
            .mail
            .mailboxes_and_lost_subscriptions(account.id)
            .await?;
        let names = Names::new(&mailboxes, &lost);
        // A name that does not exist is listed only for a subscription
        // (RFC 5258 section 3): SPECIAL-USE and no option never select it.
        let selected = |name: &Name| {
            (name.mailbox.is_some() || options.subscribed)
                && (!options.subscribed || name.subscribed)
                && (!options.special_use || !name.special_use().is_empty())
        };
        let show_subscribed = options.subscribed || options.return_subscribed;
        for name in names.all.iter().filter(|name| matches(name.name)) {
            let meets = selected(name);
            // RECURSIVEMATCH: CHILDINFO when a descendant meets the
            // selection (RFC 5258 3.5). A name that does not meet it
            // itself is listed only for a descendant the patterns do not
            // reach: 3.5 asks to leave it out when every such descendant
            // is listed anyway.
            let prefix = format!("{}{DELIMITER}", name.name);
            let child_info = options.recursive_match
                && names.all.iter().any(|other| {
                    other.name.starts_with(&prefix)
                        && selected(other)
                        && (meets || !matches(other.name))
                });
            if !meets && !child_info {
                continue;
            }
            let mut attributes = Vec::new();
            if name.mailbox.is_none() {
                attributes.push("\\NonExistent");
            }
            attributes.push(if mailboxes.iter().any(|m| m.name.starts_with(&prefix)) {
                "\\HasChildren"
            } else {
                "\\HasNoChildren"
            });
            let special = name.special_use();
            if !special.is_empty() {
                attributes.push(special);
            }
            if show_subscribed && name.subscribed {
                attributes.push("\\Subscribed");
            }
            // The STATUS comes after the LIST, but is read first: a
            // mailbox deleted meanwhile is listed as `\Noselect`, without
            // a STATUS (RFC 5819 section 2).
            let status = match (&options.return_status, name.mailbox) {
                (Some(items), Some(mailbox)) if meets => {
                    match self.status_response(mailbox.clone(), items).await? {
                        StatusAnswer::Response(out) => Some(out),
                        StatusAnswer::Gone => {
                            attributes.push("\\Noselect");
                            None
                        }
                        StatusAnswer::Unavailable => None,
                    }
                }
                _ => None,
            };
            let mut out =
                format!("* LIST ({}) \"{DELIMITER}\" ", attributes.join(" ")).into_bytes();
            encode::mailbox(&mut out, name.name);
            if child_info {
                out.extend_from_slice(b" (\"CHILDINFO\" (\"SUBSCRIBED\"))");
            }
            out.extend_from_slice(b"\r\n");
            self.send(&out).await?;
            if let Some(status) = status {
                self.send(&status).await?;
            }
        }
        self.ok(&tag, "LIST").await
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
            .delete_mailbox_keeping_subscription(account.id, mailbox.id)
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
    /// given. The new mailbox and the move are one change in the store.
    async fn rename_inbox(&mut self, tag: String, to: String) -> anyhow::Result<()> {
        let account = self.account()?;
        if let Err(error) = self.mail.rename_inbox(account.id, &to).await {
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
        // RFC 9051 6.3.7 lets the server insist that the mailbox exists,
        // but a name that stayed subscribed after its mailbox was deleted
        // or renamed is still subscribed (and subscribing it again changes
        // nothing).
        let Some(mailbox) = self.mail.mailbox_by_path(account.id, &name).await? else {
            // UNSUBSCRIBE answers OK even for a name that was not
            // subscribed (RFC 9051 6.3.8).
            let known = if subscribe {
                self.mail.is_lost_subscription(account.id, &name).await?
            } else {
                self.mail
                    .forget_lost_subscription(account.id, &name)
                    .await?;
                true
            };
            if known {
                return self.ok(&tag, what).await;
            }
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
