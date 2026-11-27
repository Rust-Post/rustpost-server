//! Outgoing mail. This is the seam between composing (JMAP, SMTP submission)
//! and delivery: callers hand over a finished message and an envelope, and
//! the outbound engine owns it from there.

use crate::{Account, Mail, MailError, Result};
use rm_core::normalize_address;
use std::sync::Arc;

/// The SMTP envelope of an outgoing message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmitEnvelope {
    pub mail_from: String,
    pub rcpt_to: Vec<String>,
}

/// The result of a successful submission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Submitted {
    /// Stable id of the submission, usable to look up its delivery status.
    pub id: String,
    /// Recipients accepted for delivery.
    pub recipients: usize,
}

impl Mail {
    /// Accepts a message for delivery on behalf of `account`. When this
    /// returns, the message is durable: the outbound engine retries remote
    /// recipients and reports failures with a DSN to the sender.
    ///
    /// Interim implementation until the outbound queue lands: local
    /// recipients are delivered directly and remote ones are refused.
    pub async fn submit(
        &self,
        account: &Account,
        envelope: SubmitEnvelope,
        raw: Arc<Vec<u8>>,
    ) -> Result<Submitted> {
        if envelope.rcpt_to.is_empty() {
            return Err(MailError::Submission("no recipients".into()));
        }
        let mut locals = Vec::with_capacity(envelope.rcpt_to.len());
        for rcpt in &envelope.rcpt_to {
            match self.lookup_recipient(&normalize_address(rcpt)).await? {
                Some(local) => locals.push(local),
                None => {
                    return Err(MailError::Submission(format!(
                        "remote delivery is not available yet: {rcpt}"
                    )));
                }
            }
        }
        for local in &locals {
            self.deliver(local, raw.clone()).await?;
        }
        Ok(Submitted {
            id: format!("local-{}", account.id),
            recipients: locals.len(),
        })
    }
}
