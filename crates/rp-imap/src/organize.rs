//! Folder and placement commands: LIST/LSUB, CREATE, DELETE, RENAME,
//! SUBSCRIBE, and COPY/MOVE with UIDPLUS answers.

use crate::{DELIMITER, Session, Wildcard, counts_wanted, status_line};
use rp_imap_wire::{ListOptions, NumSet, StatusItem, encode};
use rp_mail::{CountsWanted, Mailbox, MailboxListing};
use std::collections::{BTreeSet, HashMap, HashSet};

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

/// The attributes of a name in a LIST response, as LIST, LSUB's mailboxes
/// and SELECT in IMAP4rev2 (RFC 9051 6.3.2) report them: `\NonExistent` if
/// there is no mailbox by that name, then `\HasChildren` or
/// `\HasNoChildren`, the special use (RFC 6154), and `\Subscribed` when
/// `subscribed` (callers pass it only where it is asked for or due).
fn attributes(exists: bool, has_children: bool, special: &str, subscribed: bool) -> String {
    let mut attributes = Vec::new();
    if !exists {
        attributes.push("\\NonExistent");
    }
    attributes.push(if has_children {
        "\\HasChildren"
    } else {
        "\\HasNoChildren"
    });
    let special = special.trim();
    if !special.is_empty() {
        attributes.push(special);
    }
    if subscribed {
        attributes.push("\\Subscribed");
    }
    attributes.join(" ")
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

/// Every name an extended LIST can report. Built in time linear in the
/// names times their depth, as is everything LIST computes from it, so no
/// command costs the square of the number of folders.
struct Names<'a> {
    all: Vec<Name<'a>>,
    /// Names with a mailbox under them.
    with_children: HashSet<&'a str>,
}

impl<'a> Names<'a> {
    fn new(mailboxes: &'a [Mailbox], lost: &'a [String]) -> Self {
        let mut all = Vec::with_capacity(mailboxes.len() + lost.len());
        let mut known: HashSet<&'a str> = HashSet::new();
        for mailbox in mailboxes {
            known.insert(&mailbox.name);
            all.push(Name {
                name: &mailbox.name,
                mailbox: Some(mailbox),
                subscribed: mailbox.subscribed,
            });
        }
        for name in lost {
            if known.insert(name) {
                all.push(Name {
                    name,
                    mailbox: None,
                    subscribed: true,
                });
            }
        }
        for name in lost {
            for parent in ancestors(name) {
                if known.insert(parent) {
                    all.push(Name {
                        name: parent,
                        mailbox: None,
                        subscribed: false,
                    });
                }
            }
        }
        let with_children = mailboxes
            .iter()
            .flat_map(|mailbox| ancestors(&mailbox.name))
            .collect();
        Self { all, with_children }
    }
}

/// Whether a name meets an extended LIST's selection options. A name that
/// does not exist is listed only for a subscription (RFC 5258 section 3):
/// SPECIAL-USE and no option never select it.
fn meets_selection(options: &ListOptions, exists: bool, subscribed: bool, special: &str) -> bool {
    (exists || options.subscribed)
        && (!options.subscribed || subscribed)
        && (!options.special_use || !special.trim().is_empty())
}

/// The names above `name`: "a" and "a/b" for "a/b/c".
fn ancestors(name: &str) -> impl Iterator<Item = &str> {
    name.match_indices(DELIMITER)
        .map(move |(at, _)| &name[..at])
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
        let pattern = Wildcard::new(full.as_bytes());
        // LSUB also lists names still subscribed after their mailbox went:
        // both read at one moment, so no name shows twice or not at all.
        let MailboxListing {
            mailboxes,
            lost_subscriptions: lost,
            ..
        } = if lsub {
            self.mail
                .mailbox_listing(account.id, CountsWanted::default(), &|_| false)
                .await?
        } else {
            MailboxListing {
                mailboxes: self.mail.mailboxes(account.id).await?,
                ..MailboxListing::default()
            }
        };
        let parents: HashSet<_> = mailboxes.iter().filter_map(|m| m.parent_id).collect();
        for mailbox in &mailboxes {
            if (lsub && !mailbox.subscribed) || !pattern.matches(mailbox.name.as_bytes()) {
                continue;
            }
            let attributes = attributes(
                true,
                parents.contains(&mailbox.id),
                special_use(mailbox.role.as_deref()),
                false,
            );
            let mut out = format!("* {command} ({attributes}) \"{DELIMITER}\" ").into_bytes();
            encode::mailbox(&mut out, &mailbox.name, self.rev2);
            out.extend_from_slice(b"\r\n");
            self.send(&out).await?;
        }
        if !lsub {
            return self.ok(&tag, command).await;
        }
        // Read in one snapshot with the mailboxes, so never one of them;
        // checked anyway, as a name must show once (RFC 3501 6.3.9).
        let mailbox_names: HashSet<&str> = mailboxes.iter().map(|m| m.name.as_str()).collect();
        for name in &lost {
            if pattern.matches(name.as_bytes()) && !mailbox_names.contains(name.as_str()) {
                let mut out = format!("* LSUB () \"{DELIMITER}\" ").into_bytes();
                encode::mailbox(&mut out, name, self.rev2);
                out.extend_from_slice(b"\r\n");
                self.send(&out).await?;
            }
        }
        if full.contains('%') {
            // RFC 3501 6.3.9, for patterns with `%` only: a name that
            // matches the pattern, is not subscribed itself and has a
            // subscribed name under it that the pattern does not reach
            // (`%` stops at the delimiter) is listed too, as `\Noselect`.
            let subscribed: HashSet<&str> = mailboxes
                .iter()
                .filter(|m| m.subscribed)
                .map(|m| m.name.as_str())
                .chain(lost.iter().map(String::as_str))
                .collect();
            let mut parents = BTreeSet::new();
            for name in &subscribed {
                if pattern.matches(name.as_bytes()) {
                    continue;
                }
                for parent in ancestors(name) {
                    if !subscribed.contains(parent) && pattern.matches(parent.as_bytes()) {
                        parents.insert(parent);
                    }
                }
            }
            for parent in parents {
                let mut out = format!("* LSUB (\\Noselect) \"{DELIMITER}\" ").into_bytes();
                encode::mailbox(&mut out, parent, self.rev2);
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
        let patterns: Vec<Wildcard> = patterns
            .iter()
            .filter(|pattern| !pattern.is_empty())
            .map(|pattern| {
                Wildcard::new(canonical_pattern(&format!("{reference}{pattern}")).as_bytes())
            })
            .collect();
        let status = options.return_status.as_deref();
        let wanted = status.map(counts_wanted).unwrap_or_default();
        if status.is_some_and(|items| items.contains(&StatusItem::HighestModSeq)) {
            self.enable_condstore().await?;
        }
        // Mailboxes, lost subscriptions and counts from one snapshot, so
        // the STATUS lines need no further reads. Only the mailboxes that
        // get a STATUS line are counted: a pattern that matches little
        // costs little, however large the account.
        let with_status = |mailbox: &Mailbox| {
            patterns.iter().any(|p| p.matches(mailbox.name.as_bytes()))
                && meets_selection(
                    &options,
                    true,
                    mailbox.subscribed,
                    special_use(mailbox.role.as_deref()),
                )
        };
        let listing = self
            .mail
            .mailbox_listing(account.id, wanted, &with_status)
            .await?;
        let names = Names::new(&listing.mailboxes, &listing.lost_subscriptions);
        let matched: Vec<bool> = names
            .all
            .iter()
            .map(|name| patterns.iter().any(|p| p.matches(name.name.as_bytes())))
            .collect();
        let selected: Vec<bool> = names
            .all
            .iter()
            .map(|name| {
                meets_selection(
                    &options,
                    name.mailbox.is_some(),
                    name.subscribed,
                    name.special_use(),
                )
            })
            .collect();
        // For RECURSIVEMATCH: names with a selected descendant, and with
        // one the patterns do not reach.
        let mut below: HashMap<&str, (bool, bool)> = HashMap::new();
        if options.recursive_match {
            for (i, name) in names.all.iter().enumerate() {
                if selected[i] {
                    for parent in ancestors(name.name) {
                        let entry = below.entry(parent).or_default();
                        entry.0 = true;
                        entry.1 |= !matched[i];
                    }
                }
            }
        }
        let show_subscribed = options.subscribed || options.return_subscribed;
        for (i, name) in names.all.iter().enumerate() {
            if !matched[i] {
                continue;
            }
            let meets = selected[i];
            // CHILDINFO when a descendant meets the selection (RFC 5258
            // 3.5). A name that does not meet it itself is listed only for
            // a descendant the patterns do not reach: 3.5 asks to leave it
            // out when every such descendant is listed anyway.
            let (any_below, unreached_below) = below.get(name.name).copied().unwrap_or_default();
            let child_info = if meets { any_below } else { unreached_below };
            if !meets && !child_info {
                continue;
            }
            let attributes = attributes(
                name.mailbox.is_some(),
                names.with_children.contains(name.name),
                name.special_use(),
                show_subscribed && name.subscribed,
            );
            let mut out = format!("* LIST ({attributes}) \"{DELIMITER}\" ").into_bytes();
            encode::mailbox(&mut out, name.name, self.rev2);
            if child_info {
                out.extend_from_slice(b" (\"CHILDINFO\" (\"SUBSCRIBED\"))");
            }
            out.extend_from_slice(b"\r\n");
            self.send(&out).await?;
            // RFC 5819: a STATUS after each listed mailbox that meets the
            // selection.
            if let (Some(items), Some(mailbox), true) = (status, name.mailbox, meets) {
                let counts = listing.counts.get(&mailbox.id).copied().unwrap_or_default();
                self.send(&status_line(
                    &mailbox.name,
                    mailbox,
                    &counts,
                    items,
                    self.rev2,
                ))
                .await?;
            }
        }
        self.ok(&tag, "LIST").await
    }

    /// The untagged LIST an IMAP4rev2 SELECT or EXAMINE sends (RFC 9051
    /// 6.3.2), with its CRLF: the mailbox's name as stored and the
    /// attributes LIST gives it, `\Subscribed` included when it is
    /// subscribed, since the list "MUST be accurate". The name is the
    /// stored one, which is the one asked for: names are looked up exactly
    /// (but for INBOX) and never normalized, so no OLDNAME is due.
    pub(crate) async fn select_list_line(
        &self,
        account: rp_core::AccountId,
        mailbox: &Mailbox,
    ) -> anyhow::Result<Vec<u8>> {
        let mailboxes = self.mail.mailboxes(account).await?;
        let has_children = mailboxes.iter().any(|m| m.parent_id == Some(mailbox.id));
        let attributes = attributes(
            true,
            has_children,
            special_use(mailbox.role.as_deref()),
            mailbox.subscribed,
        );
        let mut out = format!("* LIST ({attributes}) \"{DELIMITER}\" ").into_bytes();
        encode::mailbox(&mut out, &mailbox.name, self.rev2);
        out.extend_from_slice(b"\r\n");
        Ok(out)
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
    /// in other mailboxes stay there. A mailbox with mailboxes under it is
    /// refused with HASCHILDREN, as RFC 9051 6.3.5 asks of a server that
    /// does not leave it behind as a `\Noselect` name: every mailbox here
    /// can hold mail.
    pub(crate) async fn delete(&mut self, tag: String, name: String) -> anyhow::Result<()> {
        let account = self.account()?;
        // Looked up by name under the account's lock, so a RENAME in
        // another session never makes this delete the renamed mailbox.
        match self.mail.delete_mailbox_path(account.id, &name).await {
            Ok(deleted) => {
                if self
                    .selected
                    .as_ref()
                    .is_some_and(|s| s.mailbox.id == deleted)
                {
                    self.selected = None;
                }
                self.ok(&tag, "DELETE").await
            }
            // `refused` answers a mailbox another session deleted meanwhile
            // with NO [NONEXISTENT].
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
        // By name, under the account's lock: a mailbox's subscription, or
        // a name that stayed subscribed after its mailbox was deleted or
        // renamed. UNSUBSCRIBE answers OK for any name (RFC 9051 6.3.8);
        // SUBSCRIBE wants a mailbox or a name subscribed already (6.3.7
        // lets the server insist).
        match self
            .mail
            .set_subscription(account.id, &name, subscribe)
            .await
        {
            Ok(true) => self.ok(&tag, what).await,
            Ok(false) => {
                self.line(&format!("{tag} NO [NONEXISTENT] no such mailbox"))
                    .await
            }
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
        let source_role = selected.mailbox.role.clone();
        let matched: Vec<(u32, rp_core::EmailId)> = selected
            .matching(&set, uid)
            .into_iter()
            .map(|i| (selected.rows[i].uid, selected.rows[i].email_id))
            .collect();
        let uids: Vec<u32> = matched.iter().map(|(uid, _)| *uid).collect();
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
            Err(error) => return self.refused_target(&tag, error).await,
        };
        if pairs.is_empty() {
            self.sync().await?;
            return self.ok(&tag, command).await;
        }
        // An explicit move into or out of Junk teaches the classifiers
        // (docs/spam-engine.md 8); queueing never fails the command.
        let learning = self.mail.spam_learning();
        if let Some(label) =
            rp_mail::spam_bayes::label_for_move(source_role.as_deref(), target.role.as_deref())
                .filter(|_| learning)
        {
            let emails: Vec<rp_core::EmailId> = matched
                .iter()
                .filter(|(uid, _)| pairs.iter().any(|(from, _)| from == uid))
                .map(|(_, email)| *email)
                .collect();
            self.mail
                .spam_feedback(account.id, &emails, label, source_role.as_deref())
                .await;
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
