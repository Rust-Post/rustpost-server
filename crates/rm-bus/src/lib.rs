//! Wake-up notices between sessions.
//!
//! After a change to an account commits, `rm-mail` publishes the account's
//! id; sessions watching it (IMAP IDLE, later JMAP push) wake up and read
//! the store again. A notice carries no data, so a lost or duplicated one
//! only costs a read: sessions still poll as a safety net, and the store
//! stays the only source of truth.
//!
//! [`LocalBus`] reaches sessions in this process. A cross-node bus will
//! forward remote notices into a `LocalBus`, behind the same trait.

use rm_core::AccountId;
use std::collections::HashMap;
use std::sync::Mutex;
use tokio::sync::watch;

pub trait Bus: Send + Sync + 'static {
    /// Tells every watcher of `account` that something changed.
    fn publish(&self, account: AccountId);
    /// Starts watching `account`. Only notices published after this call
    /// wake the subscription.
    fn subscribe(&self, account: AccountId) -> Subscription;
}

/// A watch on one account.
pub struct Subscription {
    receiver: watch::Receiver<u64>,
}

impl Subscription {
    /// Waits for the next notice. Notices that arrived since the last call
    /// collapse into one, so a burst of changes means one wake-up.
    /// Returns `false` if the bus is gone and no notice can ever come.
    pub async fn changed(&mut self) -> bool {
        self.receiver.changed().await.is_ok()
    }
}

/// The in-process bus: one watch channel per account that has watchers.
#[derive(Default)]
pub struct LocalBus {
    channels: Mutex<HashMap<AccountId, watch::Sender<u64>>>,
}

impl LocalBus {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Bus for LocalBus {
    fn publish(&self, account: AccountId) {
        let Ok(mut channels) = self.channels.lock() else {
            return;
        };
        let Some(sender) = channels.get(&account) else {
            return;
        };
        // Channels of accounts nobody watches any more are dropped here,
        // so the map only holds accounts with live sessions.
        if sender.receiver_count() == 0 {
            channels.remove(&account);
            return;
        }
        sender.send_modify(|n| *n = n.wrapping_add(1));
    }

    fn subscribe(&self, account: AccountId) -> Subscription {
        let mut channels = match self.channels.lock() {
            Ok(channels) => channels,
            // A poisoned map only means a panic elsewhere; its data is a
            // set of channels and is still usable.
            Err(poisoned) => poisoned.into_inner(),
        };
        let receiver = match channels.get(&account) {
            Some(sender) => sender.subscribe(),
            None => {
                let (sender, receiver) = watch::channel(0);
                channels.insert(account, sender);
                receiver
            }
        };
        Subscription { receiver }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::timeout;

    async fn woken(subscription: &mut Subscription) -> bool {
        timeout(Duration::from_millis(50), subscription.changed())
            .await
            .is_ok()
    }

    #[tokio::test]
    async fn wakes_watchers_of_the_account_only() {
        let bus = LocalBus::new();
        let (ana, eva) = (AccountId::generate(), AccountId::generate());
        let mut first = bus.subscribe(ana);
        let mut second = bus.subscribe(ana);
        let mut other = bus.subscribe(eva);

        bus.publish(ana);
        assert!(woken(&mut first).await);
        assert!(woken(&mut second).await);
        assert!(!woken(&mut other).await);
        assert!(!woken(&mut first).await, "one notice wakes once");
    }

    #[tokio::test]
    async fn bursts_collapse_and_late_watchers_miss_old_notices() {
        let bus = LocalBus::new();
        let ana = AccountId::generate();
        let mut early = bus.subscribe(ana);
        for _ in 0..5 {
            bus.publish(ana);
        }
        let mut late = bus.subscribe(ana);
        assert!(woken(&mut early).await);
        assert!(!woken(&mut early).await);
        assert!(!woken(&mut late).await);
    }

    #[tokio::test]
    async fn forgets_accounts_nobody_watches() {
        let bus = LocalBus::new();
        let ana = AccountId::generate();
        drop(bus.subscribe(ana));
        bus.publish(ana);
        assert!(bus.channels.lock().unwrap().is_empty());
        // Publishing to an account never watched is a no-op.
        bus.publish(AccountId::generate());
        let mut again = bus.subscribe(ana);
        bus.publish(ana);
        assert!(woken(&mut again).await);
    }
}
