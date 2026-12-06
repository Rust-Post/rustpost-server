//! Connection slots: how many connections a listener holds at once, in
//! total and from one client network.
//!
//! The total alone lets one address take every slot and leave none for
//! anyone else. The share per client is generous (people behind one
//! address share it) but well under the total.

use crate::limit::network_of;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

/// Why a connection got no slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Full {
    /// The listener holds as many connections as it may.
    Server,
    /// This client network holds as many as one may.
    Client,
}

struct Held {
    total: usize,
    /// Only networks with a connection open: an entry goes with its last
    /// slot, so the map is never larger than `total`.
    clients: HashMap<IpAddr, usize>,
}

struct Inner {
    max_total: usize,
    max_per_client: usize,
    held: Mutex<Held>,
}

#[derive(Clone)]
pub struct ClientSlots {
    inner: Arc<Inner>,
}

/// One connection's slot, given back when dropped.
pub struct Slot {
    inner: Arc<Inner>,
    client: IpAddr,
}

impl ClientSlots {
    pub fn new(max_total: usize, max_per_client: usize) -> Self {
        Self {
            inner: Arc::new(Inner {
                max_total,
                max_per_client,
                held: Mutex::new(Held {
                    total: 0,
                    clients: HashMap::new(),
                }),
            }),
        }
    }

    /// A slot for a connection from `ip`, counted by network: IPv6 by /64,
    /// as the login limiter does.
    pub fn admit(&self, ip: IpAddr) -> Result<Slot, Full> {
        let client = network_of(ip);
        let mut held = self.inner.held.lock().unwrap_or_else(|p| p.into_inner());
        if held.total >= self.inner.max_total {
            return Err(Full::Server);
        }
        let count = held.clients.entry(client).or_insert(0);
        if *count >= self.inner.max_per_client {
            return Err(Full::Client);
        }
        *count += 1;
        held.total += 1;
        Ok(Slot {
            inner: self.inner.clone(),
            client,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut held = self.inner.held.lock().unwrap_or_else(|p| p.into_inner());
        held.total = held.total.saturating_sub(1);
        if let Some(count) = held.clients.get_mut(&self.client) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                held.clients.remove(&self.client);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn one_client_cannot_take_every_slot() {
        let slots = ClientSlots::new(3, 2);
        let first = slots.admit(ip("10.0.0.1")).unwrap();
        let _second = slots.admit(ip("10.0.0.1")).unwrap();
        assert_eq!(slots.admit(ip("10.0.0.1")).err(), Some(Full::Client));
        let _other = slots.admit(ip("10.0.0.2")).unwrap();
        assert_eq!(slots.admit(ip("10.0.0.3")).err(), Some(Full::Server));
        // A slot given back is free for either.
        drop(first);
        let _again = slots.admit(ip("10.0.0.3")).unwrap();
        assert_eq!(slots.admit(ip("10.0.0.1")).err(), Some(Full::Server));
    }

    #[test]
    fn an_ipv6_network_is_one_client() {
        let slots = ClientSlots::new(10, 1);
        let held = slots.admit(ip("2001:db8::1")).unwrap();
        assert_eq!(slots.admit(ip("2001:db8::2")).err(), Some(Full::Client));
        let _other = slots.admit(ip("2001:db8:0:1::1")).unwrap();
        // An IPv4 client reached over IPv6 is that IPv4 client.
        let _mapped = slots.admit(ip("::ffff:10.0.0.1")).unwrap();
        assert_eq!(slots.admit(ip("10.0.0.1")).err(), Some(Full::Client));
        drop(held);
        assert!(slots.admit(ip("2001:db8::2")).is_ok());
    }

    #[test]
    fn nothing_is_kept_for_clients_that_left() {
        let slots = ClientSlots::new(10, 2);
        drop(slots.admit(ip("10.0.0.1")).unwrap());
        let held = slots.inner.held.lock().unwrap();
        assert_eq!((held.total, held.clients.len()), (0, 0));
    }
}
