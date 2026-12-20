//! Executing a plan (docs/sieve.md 3.3): one transaction per recipient for
//! the emails, the queue rows of its redirects and its automatic reply,
//! the reply claim and the daily counters; then the publish and the trace.

use super::notice;
use super::plan::{
    AutoReplyTrace, DeliveryOutcome, DeliveryPlan, FilterTrace, Inbound, InboundSource,
    MAX_REPLIES_PER_DAY, Note, TargetMailbox,
};
use super::{lift, store_error};
use crate::outbound::{Draft, Outgoing, PolicyOf};
use crate::{Account, Mail, MailError, Refusal, Result, SubmitOrigin, unix_now};
use rp_core::{MailboxId, domain_of, normalize_address};
use rp_store::sieve::{NewDelivery, ReplyClaim, ReplyWritten, ScriptErrorRecord};
use rp_store::{KeywordSet, Mailbox, NewEmail};
use std::sync::Arc;

/// The normalised domain of an address, for a queue row.
fn recipient_domain(address: &str) -> String {
    domain_of(address)
        .map(normalize_address)
        .unwrap_or_default()
}

fn unique() -> String {
    uuid::Uuid::now_v7().simple().to_string()
}

fn union(a: &KeywordSet, b: &KeywordSet) -> KeywordSet {
    let mut keywords: Vec<String> = a.keywords.iter().chain(&b.keywords).cloned().collect();
    keywords.sort();
    keywords.dedup();
    KeywordSet {
        sys_flags: a.sys_flags | b.sys_flags,
        keywords,
    }
}

/// A message queued in the delivery transaction, and what to trace for it
/// once that commits. What it took from the rate follows `RateCharge`'s
/// rules (crate::outbound): given back if dropped before
/// [`Outgoing::sending`], kept once the transaction was sent, and given
/// back after that only by [`Outgoing::not_written`].
struct Queued {
    outgoing: Outgoing,
    origin: SubmitOrigin,
}

impl std::ops::Deref for Queued {
    type Target = Outgoing;

    fn deref(&self) -> &Outgoing {
        &self.outgoing
    }
}

impl Mail {
    /// One transaction: emails, queue rows, reply claim, counters. Then
    /// publishes and traces. Mailboxes for `:create` are created first.
    pub async fn execute_delivery(
        &self,
        account: &Account,
        inbound: &Inbound<'_>,
        plan: DeliveryPlan,
    ) -> Result<DeliveryOutcome> {
        let now = unix_now();
        let mut trace = FilterTrace {
            recipient: normalize_address(inbound.rcpt),
            script: (!plan.skipped).then(|| plan.script_name.clone()).flatten(),
            result: "kept",
            notes: plan.notes.iter().map(|n| n.as_str()).collect(),
            error: plan.error_text(),
            steps: plan.steps,
            autoreply: plan.reply_declined.clone(),
            ..FilterTrace::default()
        };

        if let Some(reject) = &plan.reject {
            trace.result = "rejected";
            let mut notices = Vec::new();
            let sender = normalize_address(inbound.envelope_from);
            if inbound.source == InboundSource::Smtp {
                let verified = inbound
                    .verdict
                    .is_some_and(|v| v.sender_verified && !v.junk);
                if verified && !sender.is_empty() {
                    let bytes = notice::refusal_notice(
                        reject,
                        &inbound.raw,
                        &sender,
                        inbound.rcpt,
                        &self.policy.hostname,
                        &unique(),
                        now,
                    );
                    // Headers only, from us: under the built-in list.
                    let to = vec![(sender.clone(), recipient_domain(&sender))];
                    let origin = SubmitOrigin::filter();
                    match self
                        .queued(account, "", to, bytes, PolicyOf::Notice, None, origin, now)
                        .await
                    {
                        Ok(queued) => notices.push(queued),
                        // Unreachable today, kept as a defence: the notice
                        // is ours, carries the refused message's header as
                        // text (no file of its own) and is checked under
                        // the built-in list, which nothing in it can meet.
                        // Should that change, the notice is not sent.
                        Err(MailError::Attachment(refusal)) => {
                            tracing::warn!(account = %account.id, reason = %refusal.ascii_text(),
                                "a filter's refusal notice was refused; not sent");
                        }
                        Err(error) => return Err(error),
                    }
                    let kind = if reject.extended { "ereject" } else { "reject" };
                    trace.notice = Some((kind, sender.clone()));
                } else {
                    // RFC 5429 §2.1: log when no notice is sent.
                    tracing::info!(account = %account.id, rcpt = %inbound.rcpt,
                        "filter refused the message; no notice to an unverified sender");
                }
            }
            let mut queue_ids = Vec::new();
            if !notices.is_empty() {
                let delivery = NewDelivery {
                    notices: notices.iter().map(|q| q.message().clone()).collect(),
                    ..self.empty_delivery(account, now)
                };
                lift(self.sieve_store().deliver_planned(delivery).await)?;
                for q in notices {
                    queue_ids.push(q.message().id.clone());
                    self.trace_queued(account, &q, now);
                }
                self.wakeup.notify_one();
            }
            self.trace_filter_events(inbound, &trace, now);
            return Ok(DeliveryOutcome {
                stored: Vec::new(),
                discarded: false,
                rejected: Some(reject.clone()),
                queue_ids,
                trace,
            });
        }

        let mailboxes = self.store.mailboxes(account.id).await?;
        let default = self.default_mailbox(&mailboxes, plan.junk);
        // Folders `:create` asked for, each in its own transaction.
        let mut targets: Vec<(MailboxId, KeywordSet)> = Vec::new();
        for target in &plan.targets {
            let id = match &target.mailbox {
                TargetMailbox::Id(id) => *id,
                TargetMailbox::Create(path) => {
                    match self.create_mailbox_path(account.id, path, true).await {
                        Ok(mailbox) => mailbox.id,
                        Err(error) if error.refusal() == Some(Refusal::NameTaken) => {
                            // Made by a delivery in between, or the notes
                            // folder, which takes no filed mail (rule 7 of
                            // docs/virtual-folders.md).
                            match self.mailbox_by_path(account.id, path).await? {
                                Some(mailbox)
                                    if mailbox.role.as_deref() != Some(crate::note::NOTES_ROLE) =>
                                {
                                    mailbox.id
                                }
                                _ => {
                                    trace.notes.push(Note::MissingMailbox.as_str());
                                    default
                                }
                            }
                        }
                        // Under the notes folder: no such mailbox for a
                        // filter (rule 7 of docs/virtual-folders.md).
                        Err(error) if error.refusal() == Some(Refusal::NotesMailbox) => {
                            trace.notes.push(Note::MissingMailbox.as_str());
                            default
                        }
                        Err(error) => {
                            tracing::info!(%error, account = %account.id, %path,
                            "filter could not create a mailbox; delivering to the default");
                            trace.notes.push(Note::CreateLimit.as_str());
                            default
                        }
                    }
                }
            };
            match targets.iter_mut().find(|(m, _)| *m == id) {
                Some((_, keywords)) => *keywords = union(keywords, &target.keywords),
                None => targets.push((id, target.keywords.clone())),
            }
        }
        let mailboxes = if plan
            .targets
            .iter()
            .any(|t| matches!(t.mailbox, TargetMailbox::Create(_)))
        {
            self.store.mailboxes(account.id).await?
        } else {
            mailboxes
        };

        // One email per keyword set, in all its mailboxes.
        let mut groups: Vec<(KeywordSet, Vec<MailboxId>)> = Vec::new();
        for (id, keywords) in &targets {
            match groups.iter_mut().find(|(k, _)| k == keywords) {
                Some((_, ids)) => ids.push(*id),
                None => groups.push((keywords.clone(), vec![*id])),
            }
        }
        // Before the bytes are written and the redirect limiter is asked:
        // local mail that cannot fit waits, and leaves nothing behind. The
        // store checks again in the delivery's transaction, and only its
        // answer counts (docs/quota.md 1, rules 3 and 5). Here, the
        // filings; the redirect's fallback below, once it is known to be
        // kept.
        if !groups.is_empty() {
            self.refuse_without_room(account, inbound).await?;
        }

        // Redirects: one queue message for every target.
        let mut redirect = None;
        // Whether the redirect was refused here (its attachment, or the
        // rate), so that its fallback is kept.
        let mut fallback_kept = false;
        if !plan.redirects.is_empty() {
            let cost = u32::try_from(plan.redirects.len()).unwrap_or(u32::MAX);
            let copy = notice::redirect_copy(
                &inbound.raw,
                inbound.rcpt,
                &self.policy.hostname,
                &plan.redirects,
                now,
            );
            let to = plan
                .redirects
                .iter()
                .map(|to| (to.clone(), recipient_domain(to)))
                .collect();
            let from = plan.redirect_from.clone();
            // The copy is checked under the policy of the address that
            // received the message (docs/attachments.md rule 6), then
            // counted against the account's rate.
            let queued = self
                .queued(
                    account,
                    &from,
                    to,
                    copy,
                    PolicyOf::Recipient(inbound.rcpt),
                    Some(cost),
                    SubmitOrigin::filter(),
                    now,
                )
                .await;
            let kept = match queued {
                Ok(queued) => {
                    for to in &plan.redirects {
                        tracing::info!(account = %account.id, to = %to, "filter redirect");
                    }
                    redirect = Some(queued);
                    None
                }
                Err(MailError::RateLimited) => Some(Note::RedirectLimit),
                Err(MailError::Attachment(_)) => Some(Note::RedirectAttachment),
                Err(error) => return Err(error),
            };
            if let Some(note) = kept {
                trace.notes.push(note.as_str());
                fallback_kept = plan.redirect_fallback.is_some();
            }
        }
        // A fallback kept here is a filing like the others, and meets the
        // same check before its bytes are written. One the store's daily
        // cap keeps instead is known only in the delivery's transaction,
        // which checks it then: its bytes are written before, as they must
        // be for a copy that may be stored.
        if fallback_kept && groups.is_empty() {
            self.refuse_without_room(account, inbound).await?;
        }

        // The bytes, written once for every copy, after the redirect was
        // asked: a failure here drops a redirect whose write was not sent,
        // and its rate goes back (RateCharge rule 1).
        let needs_blob = !groups.is_empty() || plan.redirect_fallback.is_some();
        let (blob_hash, meta) = if needs_blob {
            let meta = rp_mime::encode_meta(&rp_mime::parse(&inbound.raw));
            (
                Some(self.blobs.put(account.org_id, inbound.raw.clone()).await?),
                meta,
            )
        } else {
            (None, String::new())
        };
        // The Autocrypt worker (docs/crypto.md 2.3) sees the first copy
        // filed outside Junk and Trash, when the message has the field or
        // comes from a sender the account keeps state for (the store checks
        // that in the delivery's transaction).
        let excluded: Vec<MailboxId> = mailboxes
            .iter()
            .filter(|m| matches!(m.role.as_deref(), Some("junk" | "trash")))
            .map(|m| m.id)
            .collect();
        let crypto_group = if self.crypto_inbox && !plan.junk {
            groups
                .iter()
                .position(|(_, ids)| ids.iter().any(|id| !excluded.contains(id)))
        } else {
            None
        };
        let autocrypt_field = !rp_mime::header_values(&inbound.raw, "Autocrypt").is_empty();
        let parsed = rp_mime::parse(&inbound.raw);
        let senders: Vec<&str> = parsed
            .envelope
            .from
            .iter()
            .filter_map(|a| a.address.as_deref())
            .collect();
        let autocrypt_from = match senders.as_slice() {
            [one] => Some(normalize_address(one)),
            _ => None,
        };
        let new_email =
            |mailboxes: &[MailboxId], keywords: &KeywordSet, imip: bool, crypto: bool| NewEmail {
                org_id: account.org_id,
                account_id: account.id,
                mailbox_id: mailboxes[0],
                extra_mailboxes: mailboxes[1..].to_vec(),
                keywords: keywords.clone(),
                blob_hash: blob_hash
                    .clone()
                    .unwrap_or(rp_core::BlobHash(String::new())),
                size: inbound.raw.len() as u64,
                internal_date: now,
                sys_flags: 0,
                meta: meta.clone(),
                imip,
                crypto_inbox: crypto && autocrypt_field,
                autocrypt_from: if crypto { autocrypt_from.clone() } else { None },
                quota: inbound.source.quota_check(),
            };
        let emails: Vec<NewEmail> = groups
            .iter()
            .enumerate()
            .map(|(i, (keywords, ids))| {
                new_email(ids, keywords, plan.imip && i == 0, crypto_group == Some(i))
            })
            .collect();

        let mut redirect_fallback = plan.redirect_fallback.as_ref().map(|t| {
            let id = match t.mailbox {
                TargetMailbox::Id(id) => id,
                TargetMailbox::Create(_) => default,
            };
            new_email(&[id], &t.keywords, plan.imip, false)
        });
        let mut emails = emails;
        // What the plan stores before a redirect's fallback: a fallback
        // stored here or by the store's daily limit comes after these.
        let stored_count = emails.len();
        if fallback_kept && let Some(email) = redirect_fallback.take() {
            emails.push(email);
        }

        // The automatic reply, if its claim succeeds.
        let mut reply = None;
        if let Some(planned) = &plan.reply {
            let bytes = notice::reply_message(planned, &self.policy.hostname, &unique(), now);
            let to = vec![(planned.to.clone(), recipient_domain(&planned.to))];
            // Under the policy of the address it is sent from, though its
            // envelope sender is null (docs/attachments.md rule 6).
            let queued = self
                .queued(
                    account,
                    "",
                    to,
                    bytes,
                    PolicyOf::Author(&planned.from),
                    None,
                    SubmitOrigin::auto_reply(),
                    now,
                )
                .await;
            let queued = match queued {
                Ok(queued) => Some(queued),
                Err(MailError::Attachment(_)) => {
                    trace.autoreply = Some(AutoReplyTrace {
                        source: planned.source.as_str(),
                        to: planned.to.clone(),
                        sent: false,
                        reason: Some("attachment"),
                        queue_id: None,
                    });
                    None
                }
                Err(error) => return Err(error),
            };
            let interval = i64::try_from(planned.interval_seconds).unwrap_or(i64::MAX);
            let claim = ReplyClaim {
                tracking_key: planned.tracking_key.clone(),
                recipient: planned.to.clone(),
                expires_at: now.saturating_add(interval),
            };
            reply = queued.map(|queued| (queued, claim));
        }

        let script_error = match (&plan.error, plan.script) {
            (Some(_), Some((script, modseq))) => Some(ScriptErrorRecord {
                script,
                modseq,
                message: plan.error_text().unwrap_or_default(),
            }),
            _ => None,
        };
        let policy = Self::policy_of(&lift(
            self.sieve_store().sieve_delivery_context(account.id).await,
        )?);
        let delivery = NewDelivery {
            account_id: account.id,
            now,
            emails,
            redirect: redirect.as_ref().map(|q| q.message().clone()),
            redirect_count: u32::try_from(plan.redirects.len()).unwrap_or(u32::MAX),
            redirect_fallback: if redirect.is_some() {
                redirect_fallback
            } else {
                None
            },
            max_redirects_per_day: policy.max_redirects_per_day,
            reply: reply
                .as_ref()
                .map(|(q, c)| (q.message().clone(), c.clone())),
            max_replies_per_day: MAX_REPLIES_PER_DAY,
            notices: Vec::new(),
            script_error,
        };
        // The write that may queue the redirect is sent: from here on its
        // rate stays taken, unless the answer says it was not written
        // (docs/attachments.md rule 6; a cancelled write may commit).
        if let Some(q) = redirect.as_mut() {
            q.outgoing.sending();
        }
        let written = match self.sieve_store().deliver_planned(delivery).await {
            Ok(written) => written,
            Err(error) => {
                // A refusal (a full mailbox, docs/quota.md 1, rule 3) is the
                // store's answer that the transaction wrote nothing: the
                // redirect's rate goes back (RateCharge rule 3). Any other
                // error may come after a commit: the rate stays taken.
                let refused = matches!(
                    error,
                    rp_store::sieve::SieveStoreError::Refused(_)
                        | rp_store::sieve::SieveStoreError::Store(rp_store::StoreError::Refused(_))
                );
                if refused && let Some(q) = redirect {
                    q.outgoing.not_written();
                }
                return Err(store_error(error));
            }
        };
        self.changed(account.id);

        let mut queue_ids = Vec::new();
        if let Some(q) = redirect {
            if written.redirect_queued {
                queue_ids.push(q.message().id.clone());
                self.trace_queued(account, &q, now);
                trace.redirected = Some((plan.redirects.clone(), q.message().id.clone()));
            } else {
                // Not written (the daily limit): what it took goes back.
                q.outgoing.not_written();
                trace.notes.push(Note::RedirectDailyLimit.as_str());
            }
        }
        if let (Some((q, _)), Some(planned)) = (&reply, &plan.reply) {
            let (sent, reason) = match written.reply {
                ReplyWritten::Queued => (true, None),
                ReplyWritten::Recent => (false, Some("recent")),
                ReplyWritten::Limit => (false, Some("limit")),
                ReplyWritten::None => (false, None),
            };
            if sent {
                queue_ids.push(q.message().id.clone());
                self.trace_queued(account, q, now);
            }
            trace.autoreply = Some(AutoReplyTrace {
                source: planned.source.as_str(),
                to: planned.to.clone(),
                sent,
                reason,
                queue_id: sent.then(|| q.message().id.clone()),
            });
        }
        if !queue_ids.is_empty() {
            self.wakeup.notify_one();
        }

        // Where it went, for the trace.
        let mut stored_in: Vec<MailboxId> =
            groups.iter().flat_map(|(_, ids)| ids.clone()).collect();
        if written.delivered.len() > stored_count
            && let Some(t) = &plan.redirect_fallback
        {
            stored_in.push(match t.mailbox {
                TargetMailbox::Id(id) => id,
                TargetMailbox::Create(_) => default,
            });
        }
        stored_in.dedup();
        trace.mailboxes = stored_in
            .iter()
            .filter_map(|id| mailboxes.iter().find(|m| m.id == *id))
            .map(|m| (m.name.clone(), m.role.clone()))
            .collect();
        trace.result = if plan.skipped {
            "skipped"
        } else if plan.error.is_some() {
            "error"
        } else if written.delivered.is_empty() {
            "discarded"
        } else if stored_in.iter().any(|id| *id != default) {
            "filed"
        } else {
            "kept"
        };

        // At most one error notice a day per script.
        if let (Some(count), Some((script, _))) = (written.error_count, plan.script) {
            self.store_error_notice(account, &plan, script, count, &mailboxes, now)
                .await;
        }
        self.trace_filter_events(inbound, &trace, now);
        Ok(DeliveryOutcome {
            discarded: written.delivered.is_empty(),
            stored: written.delivered,
            rejected: None,
            queue_ids,
            trace,
        })
    }

    /// plan + execute, for callers with one recipient at a time (rp-queue).
    pub async fn deliver_inbound(
        &self,
        account: &Account,
        inbound: &Inbound<'_>,
    ) -> Result<DeliveryOutcome> {
        let plan = self.plan_delivery(account, inbound).await?;
        self.execute_delivery(account, inbound, plan).await
    }

    /// Refuses local mail that does not fit in the account (docs/quota.md
    /// 1, rule 3), before anything of it is written.
    async fn refuse_without_room(&self, account: &Account, inbound: &Inbound<'_>) -> Result<()> {
        if inbound.source.quota_check() == rp_store::QuotaCheck::Enforce
            && !self
                .store
                .quota(account.id)
                .await?
                .fits(inbound.raw.len() as u64)
        {
            return Err(rp_store::StoreError::Refused(rp_store::Refusal::OverQuota).into());
        }
        Ok(())
    }

    fn empty_delivery(&self, account: &Account, now: i64) -> NewDelivery {
        NewDelivery {
            account_id: account.id,
            now,
            emails: Vec::new(),
            redirect: None,
            redirect_count: 0,
            redirect_fallback: None,
            max_redirects_per_day: 0,
            reply: None,
            max_replies_per_day: 0,
            notices: Vec::new(),
            script_error: None,
        }
    }

    fn default_mailbox(&self, mailboxes: &[Mailbox], junk: bool) -> MailboxId {
        let role = |r: &str| mailboxes.iter().find(|m| m.role.as_deref() == Some(r));
        let inbox = role("inbox").map_or(0, |m| m.id);
        if junk {
            role("junk").map_or(inbox, |m| m.id)
        } else {
            inbox
        }
    }

    /// Queues `bytes` through [`Mail::outgoing`], which signs them and
    /// checks them against `policy` (`Attachment` when refused). `from` is
    /// the envelope sender ("" for a null sender).
    #[allow(clippy::too_many_arguments)]
    async fn queued(
        &self,
        account: &Account,
        from: &str,
        recipients: Vec<(String, String)>,
        bytes: Vec<u8>,
        policy: PolicyOf<'_>,
        rate: Option<u32>,
        origin: SubmitOrigin,
        now: i64,
    ) -> Result<Queued> {
        let outgoing = self
            .outgoing(Draft {
                account,
                mail_from: from,
                recipients,
                bytes,
                policy,
                rate,
                // A filter's own copy, refused, costs the account nothing.
                refusal_counts: false,
                id: unique(),
                now: Some(now),
            })
            .await?;
        Ok(Queued { outgoing, origin })
    }

    fn trace_queued(&self, account: &Account, queued: &Queued, now: i64) {
        let m = queued.message();
        self.trace_submitted(
            &m.id,
            account.org_id,
            &account.login,
            &m.mail_from,
            &m.recipients,
            queued.outgoing.raw(),
            now,
            &queued.origin,
        );
    }

    async fn store_error_notice(
        &self,
        account: &Account,
        plan: &DeliveryPlan,
        script: rp_store::sieve::ScriptId,
        count: u64,
        mailboxes: &[Mailbox],
        now: i64,
    ) {
        let Some(inbox) = mailboxes
            .iter()
            .find(|m| m.role.as_deref() == Some("inbox"))
        else {
            return;
        };
        let domain = domain_of(&account.login).unwrap_or("localhost").to_owned();
        let bytes = notice::error_notice(
            &account.login,
            &domain,
            plan.script_name.as_deref().unwrap_or("filter"),
            &plan.error_text().unwrap_or_default(),
            count,
            plan.junk,
            &unique(),
            now,
        );
        let raw = Arc::new(bytes);
        let result = async {
            let blob_hash = self.blobs.put(account.org_id, raw.clone()).await?;
            let email = NewEmail {
                org_id: account.org_id,
                account_id: account.id,
                mailbox_id: inbox.id,
                extra_mailboxes: Vec::new(),
                keywords: KeywordSet::default(),
                blob_hash,
                size: raw.len() as u64,
                internal_date: now,
                sys_flags: 0,
                meta: rp_mime::encode_meta(&rp_mime::parse(&raw)),
                imip: false,
                crypto_inbox: false,
                autocrypt_from: None,
                // The server's own notice (docs/quota.md 1, rule 6).
                quota: rp_store::QuotaCheck::Exempt,
            };
            lift(
                self.sieve_store()
                    .store_sieve_notice(script, email, now)
                    .await,
            )
        }
        .await;
        match result {
            Ok(Some(_)) => self.changed(account.id),
            Ok(None) => {}
            Err(error) => tracing::warn!(%error, account = %account.id,
                "could not store the mail filter error notice"),
        }
    }
}
