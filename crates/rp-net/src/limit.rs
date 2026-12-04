//! Failed-login limiting, for every protocol that takes a password: one
//! set of counters, so guesses over IMAP count against the web login too.
//! The trait lets a cluster swap in shared counters;
//! the in-memory version is per node, which the scale contract allows for
//! rate counters.

use async_trait::async_trait;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[async_trait]
pub trait LoginLimiter: Send + Sync + 'static {
    /// Reserves one attempt for this address and username. `false` means
    /// refuse without checking the password. Counting before the check, not
    /// after the failure, stops a burst of parallel guesses from slipping
    /// through before any failure is recorded.
    async fn begin(&self, ip: IpAddr, username: &str) -> bool;
    /// The attempt was right: it stops counting against the address, and the
    /// username's earlier failures are forgiven.
    async fn succeeded(&self, ip: IpAddr, username: &str);

    // The mail protocols count differently, because there several logins
    // of one user at the same moment are normal: a mail client opens a
    // handful of connections at once, and every device reconnects together
    // after a restart. Reserving each attempt would refuse those. So they
    // ask first, and count only what failed. A burst of parallel guesses
    // is bounded there by the connections one client may hold.

    /// Whether this address or username is over its limit.
    async fn blocked(&self, ip: IpAddr, username: &str) -> bool;
    /// One wrong password, against the address and the username.
    async fn failed(&self, ip: IpAddr, username: &str);
    /// A right password: the username's failures are forgiven. Those of
    /// the address stay, or one valid account would wipe out the guesses
    /// made at others from the same place.
    async fn recovered(&self, username: &str);
}

#[derive(Clone, Copy, Debug)]
pub struct LoginLimits {
    pub per_ip: u32,
    /// Lower than `per_ip`, but not so low that anyone can lock a user out
    /// for long by guessing on purpose.
    pub per_user: u32,
    pub window: Duration,
}

impl Default for LoginLimits {
    fn default() -> Self {
        Self {
            per_ip: 30,
            per_user: 10,
            window: Duration::from_secs(15 * 60),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Key {
    Ip(IpAddr),
    User(String),
}

struct Window {
    started: Instant,
    count: u32,
}

/// Longest username counted on its own; longer ones share their start.
const MAX_USERNAME: usize = 256;

/// Above this many tracked keys, expired ones are dropped on the next use.
const PRUNE_AT: usize = 10_000;

pub struct MemoryLimiter {
    limits: LoginLimits,
    windows: Mutex<HashMap<Key, Window>>,
}

impl MemoryLimiter {
    pub fn new(limits: LoginLimits) -> Self {
        Self {
            limits,
            windows: Mutex::new(HashMap::new()),
        }
    }

    fn keys(ip: IpAddr, username: &str) -> (Key, Key) {
        (
            Key::Ip(network_of(ip)),
            // Bounded: what is counted is whatever the client typed.
            Key::User(
                username
                    .trim()
                    .chars()
                    .take(MAX_USERNAME)
                    .collect::<String>()
                    .to_lowercase(),
            ),
        )
    }
}

/// One IPv6 host usually owns a whole /64, so counting single addresses
/// would let it rotate past any limit.
pub fn network_of(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let prefix = u128::from(v6) & !((1u128 << 64) - 1);
                IpAddr::V6(Ipv6Addr::from(prefix))
            }
        },
    }
}

#[async_trait]
impl LoginLimiter for MemoryLimiter {
    async fn begin(&self, ip: IpAddr, username: &str) -> bool {
        let (ip, user) = Self::keys(ip, username);
        let now = Instant::now();
        let window = self.limits.window;
        let mut windows = self.windows.lock().unwrap_or_else(|p| p.into_inner());
        if windows.len() > PRUNE_AT {
            windows.retain(|_, w| now.duration_since(w.started) < window);
        }
        let current = |key: &Key| match windows.get(key) {
            Some(w) if now.duration_since(w.started) < window => w.count,
            _ => 0,
        };
        if current(&ip) >= self.limits.per_ip || current(&user) >= self.limits.per_user {
            return false;
        }
        for key in [ip, user] {
            let entry = windows.entry(key).or_insert(Window {
                started: now,
                count: 0,
            });
            if now.duration_since(entry.started) >= window {
                *entry = Window {
                    started: now,
                    count: 0,
                };
            }
            entry.count += 1;
        }
        true
    }

    async fn succeeded(&self, ip: IpAddr, username: &str) {
        let (ip, user) = Self::keys(ip, username);
        let mut windows = self.windows.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(w) = windows.get_mut(&ip) {
            w.count = w.count.saturating_sub(1);
        }
        windows.remove(&user);
    }

    async fn blocked(&self, ip: IpAddr, username: &str) -> bool {
        let (ip, user) = Self::keys(ip, username);
        let now = Instant::now();
        let window = self.limits.window;
        let windows = self.windows.lock().unwrap_or_else(|p| p.into_inner());
        let current = |key: &Key| match windows.get(key) {
            Some(w) if now.duration_since(w.started) < window => w.count,
            _ => 0,
        };
        current(&ip) >= self.limits.per_ip || current(&user) >= self.limits.per_user
    }

    async fn failed(&self, ip: IpAddr, username: &str) {
        let (ip, user) = Self::keys(ip, username);
        let now = Instant::now();
        let window = self.limits.window;
        let mut windows = self.windows.lock().unwrap_or_else(|p| p.into_inner());
        if windows.len() > PRUNE_AT {
            windows.retain(|_, w| now.duration_since(w.started) < window);
        }
        for key in [ip, user] {
            let entry = windows.entry(key).or_insert(Window {
                started: now,
                count: 0,
            });
            if now.duration_since(entry.started) >= window {
                *entry = Window {
                    started: now,
                    count: 0,
                };
            }
            entry.count += 1;
        }
    }

    async fn recovered(&self, username: &str) {
        let (_, user) = Self::keys(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), username);
        let mut windows = self.windows.lock().unwrap_or_else(|p| p.into_inner());
        windows.remove(&user);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter(per_ip: u32, per_user: u32) -> MemoryLimiter {
        MemoryLimiter::new(LoginLimits {
            per_ip,
            per_user,
            window: Duration::from_secs(60),
        })
    }

    #[tokio::test]
    async fn limits_per_user_across_addresses() {
        let limiter = limiter(100, 2);
        assert!(limiter.begin("10.0.0.1".parse().unwrap(), "ana").await);
        assert!(limiter.begin("10.0.0.2".parse().unwrap(), "ANA ").await);
        assert!(!limiter.begin("10.0.0.3".parse().unwrap(), "ana").await);
        assert!(limiter.begin("10.0.0.3".parse().unwrap(), "eva").await);
    }

    #[tokio::test]
    async fn limits_per_ipv6_network() {
        let limiter = limiter(2, 100);
        assert!(limiter.begin("2001:db8::1".parse().unwrap(), "a").await);
        assert!(limiter.begin("2001:db8::2".parse().unwrap(), "b").await);
        assert!(!limiter.begin("2001:db8::ffff".parse().unwrap(), "c").await);
        assert!(limiter.begin("2001:db8:0:1::1".parse().unwrap(), "c").await);
    }

    #[tokio::test]
    async fn success_forgives_the_user_and_refunds_the_address() {
        let limiter = limiter(2, 2);
        let ip = "10.0.0.1".parse().unwrap();
        assert!(limiter.begin(ip, "ana").await);
        limiter.succeeded(ip, "ana").await;
        assert!(limiter.begin(ip, "ana").await);
        assert!(limiter.begin(ip, "ana").await);
        assert!(!limiter.begin(ip, "ana").await);
    }

    #[tokio::test]
    async fn window_expires() {
        let limiter = MemoryLimiter::new(LoginLimits {
            per_ip: 1,
            per_user: 1,
            window: Duration::from_millis(50),
        });
        let ip = "10.0.0.1".parse().unwrap();
        assert!(limiter.begin(ip, "ana").await);
        assert!(!limiter.begin(ip, "ana").await);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(limiter.begin(ip, "ana").await);
    }

    #[tokio::test]
    async fn failures_block_and_a_success_forgives_only_the_user() {
        let limiter = limiter(3, 2);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        // Asking reserves nothing: many logins at once are all let in.
        for _ in 0..10 {
            assert!(!limiter.blocked(ip, "ana").await);
        }
        limiter.failed(ip, "ana").await;
        limiter.failed(ip, "Ana ").await;
        assert!(limiter.blocked(ip, "ana").await);
        assert!(limiter.blocked("10.0.0.2".parse().unwrap(), "ana").await);
        assert!(!limiter.blocked(ip, "eva").await);
        // The right password forgives ana, not the address.
        limiter.recovered("ana").await;
        assert!(!limiter.blocked(ip, "ana").await);
        limiter.failed(ip, "eva").await;
        assert!(limiter.blocked(ip, "ana").await);
        assert!(!limiter.blocked("10.0.0.2".parse().unwrap(), "ana").await);
        // Both ways of counting share the counters.
        assert!(!limiter.begin(ip, "ana").await);
    }

    #[tokio::test]
    async fn long_usernames_share_one_counter() {
        let limiter = limiter(100, 1);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let long = "a".repeat(MAX_USERNAME);
        limiter.failed(ip, &format!("{long}1")).await;
        assert!(limiter.blocked(ip, &format!("{long}2")).await);
    }
}
