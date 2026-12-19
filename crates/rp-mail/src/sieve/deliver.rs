//! Executing a plan (docs/sieve.md 3.3): one transaction per recipient for
//! the emails, the queue rows of its redirects and its automatic reply,
//! the reply claim and the daily counters; then the publish and the trace.

use super::notice;
use super::plan::{
    AutoReplyTrace, DeliveryOutcome, DeliveryPlan, FilterTrace, Inbound, InboundSource,
    MAX_REPLIES_PER_DAY, Note, TargetMailbox,
};
use super::{lift, store_error};
use crate::{Account, Mail, Refusal, Result, SubmitOrigin, unix_now};
use rp_core::{MailboxId, domain_of, normalize_address};
use rp_store::sieve::{NewDelivery, ReplyClaim, ReplyWritten, ScriptErrorRecord};
use rp_store::{KeywordSet, Mailbox, NewEmail, NewQueuedMessage};
use std::sync::Arc;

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
/// once that commits.
struct Queued {
    message: NewQueuedMessage,
    raw: Arc<Vec<u8>>,
    origin: SubmitOrigin,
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
                    notices.push(
                        self.queued(account, "", &sender, bytes, SubmitOrigin::filter(), now)
                            .await?,
                    );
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
                    notices: notices.iter().map(|q| q.message.clone()).collect(),
                    ..self.empty_delivery(account, now)
                };
                lift(self.sieve_store().deliver_planned(delivery).await)?;
                for q in notices {
                    queue_ids.push(q.message.id.clone());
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
        let needs_blob = !groups.is_empty() || plan.redirect_fallback.is_some();
        // Before the bytes are written and the redirect limiter is asked:
        // local mail that cannot fit waits, and leaves nothing behind. The
        // store checks again in the delivery's transaction, and only its
        // answer counts (docs/quota.md 1, rules 3 and 5).
        // Only filings: a redirect fallback is stored only when the daily
        // cap stops the redirect, and the store checks it then.
        if !groups.is_empty()
            && inbound.source.quota_check() == rp_store::QuotaCheck::Enforce
            && !self
                .store
                .quota(account.id)
                .await?
                .fits(inbound.raw.len() as u64)
        {
            return Err(rp_store::StoreError::Refused(rp_store::Refusal::OverQuota).into());
        }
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

        // Redirects: one queue message for every target.
        let mut redirect = None;
        let mut redirect_fallback = plan.redirect_fallback.as_ref().map(|t| {
            let id = match t.mailbox {
                TargetMailbox::Id(id) => id,
                TargetMailbox::Create(_) => default,
            };
            new_email(&[id], &t.keywords, plan.imip, false)
        });
        let mut emails = emails;
        if !plan.redirects.is_empty() {
            let cost = u32::try_from(plan.redirects.len()).unwrap_or(u32::MAX);
            if self
                .policy
                .limiter
                .try_acquire(&account.id.to_string(), cost)
            {
                let copy = notice::redirect_copy(
                    &inbound.raw,
                    inbound.rcpt,
                    &self.policy.hostname,
                    &plan.redirects,
                    now,
                );
                let from = plan.redirect_from.clone();
                let mut queued = self
                    .queued(account, &from, "", copy, SubmitOrigin::filter(), now)
                    .await?;
                queued.message.recipients = plan
                    .redirects
                    .iter()
                    .map(|to| {
                        let domain = domain_of(to).map(normalize_address).unwrap_or_default();
                        (to.clone(), domain)
                    })
                    .collect();
                for to in &plan.redirects {
                    tracing::info!(account = %account.id, to = %to, "filter redirect");
                }
                redirect = Some(queued);
            } else {
                trace.notes.push(Note::RedirectLimit.as_str());
                if let Some(email) = redirect_fallback.take() {
                    emails.push(email);
                }
            }
        }

        // The automatic reply, if its claim succeeds.
        let mut reply = None;
        if let Some(planned) = &plan.reply {
            let bytes = notice::reply_message(planned, &self.policy.hostname, &unique(), now);
            let queued = self
                .queued(
                    account,
                    "",
                    &planned.to,
                    bytes,
                    SubmitOrigin::auto_reply(),
                    now,
                )
                .await?;
            let interval = i64::try_from(planned.interval_seconds).unwrap_or(i64::MAX);
            let claim = ReplyClaim {
                tracking_key: planned.tracking_key.clone(),
                recipient: planned.to.clone(),
                expires_at: now.saturating_add(interval),
            };
            reply = Some((queued, claim));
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
        let stored_count = emails.len();
        let delivery = NewDelivery {
            account_id: account.id,
            now,
            emails,
            redirect: redirect.as_ref().map(|q| q.message.clone()),
            redirect_count: u32::try_from(plan.redirects.len()).unwrap_or(u32::MAX),
            redirect_fallback: if redirect.is_some() {
                redirect_fallback
            } else {
                None
            },
            max_redirects_per_day: policy.max_redirects_per_day,
            reply: reply.as_ref().map(|(q, c)| (q.message.clone(), c.clone())),
            max_replies_per_day: MAX_REPLIES_PER_DAY,
            notices: Vec::new(),
            script_error,
        };
        let written = self
            .sieve_store()
            .deliver_planned(delivery)
            .await
            .map_err(store_error)?;
        self.changed(account.id);

        let mut queue_ids = Vec::new();
        if let Some(q) = &redirect {
            if written.redirect_queued {
                queue_ids.push(q.message.id.clone());
                self.trace_queued(account, q, now);
                trace.redirected = Some((plan.redirects.clone(), q.message.id.clone()));
            } else {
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
                queue_ids.push(q.message.id.clone());
                self.trace_queued(account, q, now);
            }
            trace.autoreply = Some(AutoReplyTrace {
                source: planned.source.as_str(),
                to: planned.to.clone(),
                sent,
                reason,
                queue_id: sent.then(|| q.message.id.clone()),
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

    /// Signs and stores an outgoing message and describes its queue row.
    /// `from` is the envelope sender ("" for a null sender); `to` is the
    /// single recipient, if there is one.
    async fn queued(
        &self,
        account: &Account,
        from: &str,
        to: &str,
        bytes: Vec<u8>,
        origin: SubmitOrigin,
        now: i64,
    ) -> Result<Queued> {
        let signed = self.sign_outbound(bytes, from).await?;
        let raw = Arc::new(signed);
        let blob_hash = self.blobs.put(account.org_id, raw.clone()).await?;
        let retry_for = i64::try_from(self.policy.retry_for.as_secs()).unwrap_or(i64::MAX);
        let recipients = if to.is_empty() {
            Vec::new()
        } else {
            let domain = domain_of(to).map(normalize_address).unwrap_or_default();
            vec![(to.to_owned(), domain)]
        };
        Ok(Queued {
            message: NewQueuedMessage {
                id: unique(),
                org_id: account.org_id,
                account_id: account.id,
                blob_hash,
                size: raw.len() as u64,
                mail_from: from.to_owned(),
                created_at: now,
                expires_at: now.saturating_add(retry_for),
                recipients,
            },
            raw,
            origin,
        })
    }

    fn trace_queued(&self, account: &Account, queued: &Queued, now: i64) {
        let m = &queued.message;
        self.trace_submitted(
            &m.id,
            account.org_id,
            &account.login,
            &m.mail_from,
            &m.recipients,
            &queued.raw,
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
