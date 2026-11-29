//! What the outbound engine (`rp-queue`) needs from the domain: leased
//! access to queued recipients, the queued bytes and the message trace.

use crate::{Mail, Result};
use rp_core::AccountId;
use rp_store::{DeliveryEvent, DeliveryUpdate, QueuedMessage, QueuedRcpt};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

/// Settings for outgoing mail that every submission path shares.
#[derive(Clone)]
pub struct OutboundPolicy {
    /// Most recipients one submission may have.
    pub max_recipients: usize,
    /// How long a recipient is retried before it fails for good.
    pub retry_for: Duration,
    /// Sign with each local domain's DKIM key.
    pub dkim: bool,
    /// Add an Ed25519 signature next to the RSA one. Off until the domain
    /// publishes the Ed25519 record too, or some verifiers report a failure.
    pub dkim_ed25519: bool,
    /// Recipients per account, per node.
    pub limiter: Arc<dyn crate::RateLimiter>,
    /// This server's name, for the `Received` field of redirected copies
    /// and the Message-IDs of automatic replies.
    pub hostname: String,
}

impl Default for OutboundPolicy {
    fn default() -> Self {
        Self {
            max_recipients: 100,
            retry_for: Duration::from_secs(5 * 24 * 3600),
            dkim: true,
            dkim_ed25519: false,
            limiter: Arc::new(crate::Unlimited),
            hostname: "localhost".into(),
        }
    }
}

impl Mail {
    pub fn with_outbound_policy(mut self, policy: OutboundPolicy) -> Self {
        self.policy = Arc::new(policy);
        self
    }

    pub fn outbound_policy(&self) -> &OutboundPolicy {
        &self.policy
    }

    /// Signalled after each submission, so a worker on this node starts
    /// right away. Other nodes find the work when they next poll.
    pub fn queue_wakeup(&self) -> Arc<Notify> {
        self.wakeup.clone()
    }

    /// See [`rp_store::Store::claim_deliveries`].
    pub async fn claim_deliveries(
        &self,
        lease_owner: &str,
        now: i64,
        lease_until: i64,
        limit: i64,
    ) -> Result<Vec<QueuedRcpt>> {
        Ok(self
            .store
            .claim_deliveries(lease_owner, now, lease_until, limit)
            .await?)
    }

    /// See [`rp_store::Store::finish_delivery`].
    pub async fn finish_delivery(&self, lease_owner: &str, update: DeliveryUpdate) -> Result<bool> {
        Ok(self.store.finish_delivery(lease_owner, update).await?)
    }

    pub async fn queued_message(&self, id: &str) -> Result<Option<QueuedMessage>> {
        Ok(self.store.queued_message(id).await?)
    }

    pub async fn queued_message_raw(&self, message: &QueuedMessage) -> Result<Vec<u8>> {
        Ok(self.blobs.get(message.org_id, &message.blob_hash).await?)
    }

    pub async fn queued_recipients(&self, id: &str) -> Result<Vec<QueuedRcpt>> {
        Ok(self.store.queued_recipients(id).await?)
    }

    pub async fn trace_delivery(&self, event: DeliveryEvent) -> Result<()> {
        Ok(self.store.add_delivery_event(event).await?)
    }

    /// The message trace, oldest first.
    pub async fn delivery_events(&self, id: &str) -> Result<Vec<DeliveryEvent>> {
        Ok(self.store.delivery_events(id).await?)
    }

    /// Forgets messages that finished before `before` (Unix seconds).
    pub async fn purge_queue(&self, before: i64) -> Result<u64> {
        Ok(self.store.purge_queue(before).await?)
    }

    /// The recipients of one of `account`'s submissions with their delivery
    /// state, or `None` if the id is unknown or belongs to someone else.
    pub async fn submission_status(
        &self,
        account: AccountId,
        id: &str,
    ) -> Result<Option<Vec<QueuedRcpt>>> {
        match self.store.queued_message(id).await? {
            Some(message) if message.account_id == account => {
                Ok(Some(self.store.queued_recipients(id).await?))
            }
            _ => Ok(None),
        }
    }
}
