//! Who may connect and who may try a password: one set of counters for
//! every protocol, so that guesses over IMAP count against the web login
//! too. They are in memory and per node, which the scale contract allows
//! for rate counters. The limits are an administrator's
//! (docs/server-settings.md) and change while the server runs.
//!
//! Rules:
//!
//! 1. A password is checked only while its username and its client network
//!    are both under their limit of failures in the window, checks still
//!    running included: no burst of parallel guesses goes over a limit.
//! 2. An attempt that finds only running checks in its way waits for them,
//!    at most [`MAX_WAIT`]: several logins of one user at the same moment
//!    are normal (a mail client opens a handful of connections at once).
//! 3. Every attempt ends exactly once, at most [`CHECK_LIMIT`] after it
//!    began. A wrong password is a failure; a right one and a check that
//!    could not be made in that time, or panicked, are not. A check goes on when its
//!    client leaves: only its end tells which it was. An attempt dropped
//!    without a check counts as a failure.
//! 4. A right password makes its network a known one of that username.
//!    Attempts from a known network are counted apart, so that strangers
//!    guessing at a username do not lock its owner out.
//! 5. A right password forgives only the failures of the counter it was
//!    counted in. It never forgives those of the client network, nor, once
//!    the network is known, those of strangers: otherwise every login of
//!    the owner would give them new guesses. Nor does it when the network
//!    became known while the attempt ran.
//! 6. A trusted network has no limit as a client, neither of failures nor
//!    of connections. The limits per username, and the total of each
//!    listener, hold for it too.
//! 7. A connection's slot is given back when the connection ends. A lower
//!    limit ends no connection; it only refuses new ones.
//!    Connections that were let in as trusted take nothing from the share
//!    of the others in their network.
//! 8. What is kept is bounded: a counter goes when its window has passed,
//!    and a known network after [`KNOWN_FOR`]. Each username has at most
//!    [`MAX_KNOWN`] known networks, and no username takes another's away.

use rp_core::Cidr;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::{Instant, timeout, timeout_at};

/// How long an attempt waits for the running ones before it is refused.
pub const MAX_WAIT: Duration = Duration::from_secs(30);
/// How long a password check may take: less than [`MAX_WAIT`], so that the
/// attempts next in line for a database that hangs get their turn.
pub const CHECK_LIMIT: Duration = Duration::from_secs(20);
/// How long a network stays known after the last right password from it.
pub const KNOWN_FOR: Duration = Duration::from_secs(30 * 24 * 3600);
/// Known networks kept for each username, which a right password proved to
/// exist; the longest unused goes first.
const MAX_KNOWN: usize = 100;
/// Above this many entries, what has expired is dropped, at most once per
/// [`SWEEP_EVERY`]: a sweep reads every entry.
const SWEEP_AT: usize = 10_000;
const SWEEP_EVERY: Duration = Duration::from_secs(60);
/// Longest username counted on its own; longer ones share their start.
const MAX_USERNAME: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Listener {
    Imap,
    /// Mail from other servers.
    Smtp,
    Submission,
    ManageSieve,
}

/// Connections one client network may hold on each listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shares {
    pub imap: usize,
    pub smtp: usize,
    pub submission: usize,
    pub managesieve: usize,
}

/// The limits in effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessPolicy {
    /// Failed logins for one username, in `window`.
    pub failed_per_user: u32,
    /// Failed logins from one client network, in `window`.
    pub failed_per_client: u32,
    pub window: Duration,
    pub connections: Shares,
    /// Networks many people share (rule 6).
    pub trusted: Vec<Cidr>,
    /// Trust the addresses of Microsoft's mail service too: the new Outlook
    /// and Outlook for phones connect from there, not from the user's own
    /// network.
    pub trust_microsoft: bool,
}

impl Default for AccessPolicy {
    fn default() -> Self {
        Self {
            failed_per_user: 10,
            failed_per_client: 30,
            window: Duration::from_secs(15 * 60),
            connections: Shares {
                imap: 128,
                smtp: 50,
                submission: 50,
                managesieve: 16,
            },
            trusted: Vec::new(),
            trust_microsoft: true,
        }
    }
}

impl AccessPolicy {
    fn trusts(&self, ip: IpAddr) -> bool {
        self.trusted.iter().any(|network| network.contains(ip))
            || (self.trust_microsoft && crate::microsoft::contains(ip))
    }

    fn share(&self, listener: Listener) -> usize {
        match listener {
            Listener::Imap => self.connections.imap,
            Listener::Smtp => self.connections.smtp,
            Listener::Submission => self.connections.submission,
            Listener::ManageSieve => self.connections.managesieve,
        }
    }
}

/// One client: an IPv4 address, or an IPv6 /64, which one host usually owns
/// whole and could otherwise rotate through past any limit.
pub fn network_of(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let prefix = u128::from(v6) & !((1u128 << 64) - 1);
            IpAddr::V6(Ipv6Addr::from(prefix))
        }
        v4 => v4,
    }
}

/// What failures are counted by.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Key {
    Client(IpAddr),
    /// A username, from networks not known for it.
    User(String),
    /// A username, from one network known for it.
    UserAt(String, IpAddr),
}

struct Counter {
    /// When the window of `failed` began.
    since: Instant,
    failed: u32,
    /// Checks running now. They belong to no window.
    running: u32,
}

struct Logins {
    counters: HashMap<Key, Counter>,
    /// When each username last logged in from each of its networks.
    known: HashMap<String, HashMap<IpAddr, Instant>>,
    swept: Instant,
}

struct Inner {
    policy: RwLock<Arc<AccessPolicy>>,
    logins: Mutex<Logins>,
    /// Told after every attempt that ends and every new policy.
    changed: Notify,
}

/// The counters and the limits. Clones share them.
#[derive(Clone)]
pub struct Access {
    inner: Arc<Inner>,
}

impl Default for Access {
    fn default() -> Self {
        Self::new(AccessPolicy::default())
    }
}

enum Decision {
    Go(Attempt),
    /// Only running checks are in the way.
    Wait,
    Refuse,
}

/// Why [`Attempt::check`] has no answer.
#[derive(Debug, thiserror::Error)]
pub enum Unchecked<E> {
    #[error("{0}")]
    Failed(E),
    #[error("checking the password took too long")]
    TimedOut,
    #[error("the password check died")]
    Died,
}

/// A password check that may be made, with [`Attempt::check`].
#[must_use = "dropping an attempt counts it as a wrong password"]
pub struct Attempt {
    inner: Arc<Inner>,
    username: String,
    client: IpAddr,
    /// The username's counter, and the client network's unless trusted.
    user_key: Key,
    client_key: Option<Key>,
    ended: bool,
}

enum Outcome {
    Right,
    Wrong,
    Undecided,
}

fn lock(logins: &Mutex<Logins>) -> MutexGuard<'_, Logins> {
    logins.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Access {
    pub fn new(policy: AccessPolicy) -> Self {
        Self {
            inner: Arc::new(Inner {
                policy: RwLock::new(Arc::new(policy)),
                logins: Mutex::new(Logins {
                    counters: HashMap::new(),
                    known: HashMap::new(),
                    swept: Instant::now(),
                }),
                changed: Notify::new(),
            }),
        }
    }

    pub fn policy(&self) -> Arc<AccessPolicy> {
        self.inner.policy()
    }

    /// Replaces the limits. Failures counted so far stay counted.
    pub fn set_policy(&self, policy: AccessPolicy) {
        *self
            .inner
            .policy
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(policy);
        self.inner.changed.notify_waiters();
    }

    /// Asks to check a password. `None`: refuse without checking it.
    pub async fn login(&self, ip: IpAddr, username: &str) -> Option<Attempt> {
        let username: String = username
            .trim()
            .chars()
            .take(MAX_USERNAME)
            .collect::<String>()
            .to_lowercase();
        let deadline = Instant::now() + MAX_WAIT;
        loop {
            // Made before looking: it hears of every `notify_waiters` from
            // here on, so an attempt that ends in between still wakes this
            // one.
            let changed = self.inner.changed.notified();
            match self.decide(ip, &username) {
                Decision::Go(attempt) => return Some(attempt),
                Decision::Refuse => return None,
                Decision::Wait => timeout_at(deadline, changed).await.ok()?,
            }
        }
    }

    fn decide(&self, ip: IpAddr, username: &str) -> Decision {
        let policy = self.policy();
        let client = network_of(ip);
        let now = Instant::now();
        let mut logins = lock(&self.inner.logins);
        logins.sweep(now, policy.window);
        let user_key = if logins.knows(username, client, now) {
            Key::UserAt(username.to_owned(), client)
        } else {
            Key::User(username.to_owned())
        };
        let client_key = (!policy.trusts(ip)).then_some(Key::Client(client));
        let mut wait = false;
        for (key, limit) in [
            (Some(&user_key), policy.failed_per_user),
            (client_key.as_ref(), policy.failed_per_client),
        ] {
            let Some(counter) = key.and_then(|key| logins.counters.get(key)) else {
                continue;
            };
            let failed = counter.failed_at(now, policy.window);
            if failed >= limit {
                return Decision::Refuse;
            }
            wait |= failed.saturating_add(counter.running) >= limit;
        }
        if wait {
            return Decision::Wait;
        }
        for key in [Some(&user_key), client_key.as_ref()].into_iter().flatten() {
            logins
                .counters
                .entry(key.clone())
                .or_insert(Counter {
                    since: now,
                    failed: 0,
                    running: 0,
                })
                .running += 1;
        }
        Decision::Go(Attempt {
            inner: self.inner.clone(),
            username: username.to_owned(),
            client,
            user_key,
            client_key,
            ended: false,
        })
    }

    /// The connection slots of one listener, `total` in all.
    pub fn slots(&self, listener: Listener, total: usize) -> ClientSlots {
        ClientSlots {
            access: self.clone(),
            listener,
            total,
            held: Arc::default(),
        }
    }
}

impl Inner {
    fn policy(&self) -> Arc<AccessPolicy> {
        self.policy
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Counter {
    fn failed_at(&self, now: Instant, window: Duration) -> u32 {
        if now.duration_since(self.since) < window {
            self.failed
        } else {
            0
        }
    }
}

impl Logins {
    fn knows(&self, username: &str, client: IpAddr, now: Instant) -> bool {
        self.known
            .get(username)
            .and_then(|networks| networks.get(&client))
            .is_some_and(|last| now.duration_since(*last) < KNOWN_FOR)
    }

    fn sweep(&mut self, now: Instant, window: Duration) {
        if self.counters.len().max(self.known.len()) <= SWEEP_AT
            || now.duration_since(self.swept) < SWEEP_EVERY
        {
            return;
        }
        self.swept = now;
        self.counters
            .retain(|_, counter| counter.running > 0 || counter.failed_at(now, window) > 0);
        self.known.retain(|_, networks| {
            networks.retain(|_, last| now.duration_since(*last) < KNOWN_FOR);
            !networks.is_empty()
        });
    }

    fn remember(&mut self, username: &str, client: IpAddr, now: Instant) {
        let networks = self.known.entry(username.to_owned()).or_default();
        networks.insert(client, now);
        if networks.len() > MAX_KNOWN {
            let oldest = networks.iter().min_by_key(|(_, last)| **last);
            if let Some(oldest) = oldest.map(|(network, _)| *network) {
                networks.remove(&oldest);
            }
        }
    }
}

impl Attempt {
    /// Runs `check`, which finds what the password opens: `None` when it is
    /// wrong or there is no such user. It runs in a task of its own, so it
    /// goes on when the caller is dropped, and is given up after
    /// [`CHECK_LIMIT`].
    pub async fn check<T: Send + 'static, E: Send + 'static>(
        self,
        check: impl Future<Output = Result<Option<T>, E>> + Send + 'static,
    ) -> Result<Option<T>, Unchecked<E>> {
        let checked = tokio::spawn(async move {
            match timeout(CHECK_LIMIT, check).await {
                Ok(Ok(Some(found))) => {
                    self.right();
                    Ok(Some(found))
                }
                Ok(Ok(None)) => {
                    self.wrong();
                    Ok(None)
                }
                Ok(Err(error)) => {
                    self.undecided();
                    Err(Unchecked::Failed(error))
                }
                Err(_) => {
                    self.undecided();
                    Err(Unchecked::TimedOut)
                }
            }
        });
        checked.await.unwrap_or(Err(Unchecked::Died))
    }

    /// The password was right.
    fn right(mut self) {
        self.end(Outcome::Right);
    }

    /// The password was wrong, or there is no such user.
    fn wrong(mut self) {
        self.end(Outcome::Wrong);
    }

    /// The password could not be checked (the database did not answer).
    fn undecided(mut self) {
        self.end(Outcome::Undecided);
    }

    fn end(&mut self, outcome: Outcome) {
        if std::mem::replace(&mut self.ended, true) {
            return;
        }
        let window = self.inner.policy().window;
        let now = Instant::now();
        let mut logins = lock(&self.inner.logins);
        // Strangers' failures, if the network became known meanwhile.
        let strangers =
            matches!(self.user_key, Key::User(_)) && logins.knows(&self.username, self.client, now);
        for key in [Some(&self.user_key), self.client_key.as_ref()]
            .into_iter()
            .flatten()
        {
            let Some(counter) = logins.counters.get_mut(key) else {
                continue;
            };
            counter.running = counter.running.saturating_sub(1);
            match outcome {
                Outcome::Wrong => {
                    let failed = counter.failed_at(now, window);
                    if failed == 0 {
                        counter.since = now;
                    }
                    counter.failed = failed.saturating_add(1);
                }
                Outcome::Right if *key == self.user_key && !strangers => counter.failed = 0,
                Outcome::Right | Outcome::Undecided => {}
            }
            if counter.running == 0 && counter.failed == 0 {
                logins.counters.remove(key);
            }
        }
        if matches!(outcome, Outcome::Right) {
            logins.remember(&self.username, self.client, now);
        }
        drop(logins);
        self.inner.changed.notify_waiters();
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        // A check that panicked found nothing.
        self.end(if std::thread::panicking() {
            Outcome::Undecided
        } else {
            Outcome::Wrong
        });
    }
}

/// Why a connection got no slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Full {
    /// The listener holds as many connections as it may.
    Server,
    /// This client network holds as many as one may.
    Client,
}

#[derive(Default)]
struct Held {
    total: usize,
    /// Connections that count against the share of their network. An entry
    /// goes with its last slot, so the map is never larger than `total`.
    clients: HashMap<IpAddr, usize>,
}

/// How many connections a listener holds, in total and by client network.
#[derive(Clone)]
pub struct ClientSlots {
    access: Access,
    listener: Listener,
    total: usize,
    held: Arc<Mutex<Held>>,
}

/// One connection's slot, given back when dropped.
pub struct Slot {
    held: Arc<Mutex<Held>>,
    /// The network whose share it takes from: none when let in as trusted.
    client: Option<IpAddr>,
}

impl ClientSlots {
    /// A slot for a connection from `ip`.
    pub fn admit(&self, ip: IpAddr) -> Result<Slot, Full> {
        let policy = self.access.policy();
        let client = (!policy.trusts(ip)).then(|| network_of(ip));
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if held.total >= self.total {
            return Err(Full::Server);
        }
        if let Some(client) = client {
            let count = held.clients.get(&client).copied().unwrap_or(0);
            if count >= policy.share(self.listener) {
                return Err(Full::Client);
            }
            held.clients.insert(client, count + 1);
        }
        held.total += 1;
        Ok(Slot {
            held: self.held.clone(),
            client,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        held.total = held.total.saturating_sub(1);
        let Some(client) = self.client else {
            return;
        };
        if let Some(count) = held.clients.get_mut(&client) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                held.clients.remove(&client);
            }
        }
    }
}

#[cfg(test)]
#[path = "access_tests.rs"]
mod tests;
