//! Sender reputation (docs/spam-engine.md 5, "reputation"): decayed
//! counters per sender, what they mean, and the analyzer that reads them.
//!
//! Rules this module keeps:
//!
//! 1. A sender's address or domain is used only when the message is
//!    authenticated for it: the address only when its domain is the
//!    authenticated domain (docs/spam-engine.md rule 9). An unauthenticated
//!    message gets only its IP's reputation, never `REP_GOOD`,
//!    `KNOWN_CONTACT` or `CORRESPONDENT`, and its sightings count only for
//!    the IP. (Its From address and domain are looked up for
//!    `FIRST_TIME_SENDER` alone, which can only add score.)
//! 2. Reputation belongs to an organization: the counters a recipient's
//!    verdict reads are those of the recipient's organization, plus the
//!    global ones that only administrator training writes (rule 7). One
//!    tenant's reports never change another tenant's verdicts. A recipient
//!    without an organization reads the global counters only and adds
//!    nothing to any.
//! 3. Every counter decays exponentially with `halfLifeDays`; the short
//!    counter for spikes with [`SHORT_HALF_LIFE_DAYS`]. Adding an update
//!    made at time `t` to a counter as of `T` gives the same result in any
//!    order ([`combine`]), so batches of several nodes can be applied in
//!    any order.
//! 4. A sender is bad from `badRatio` spam reports per message seen, once
//!    seen `minMessages` times (reports count as sightings too, so a sender
//!    known only from training files can be bad). It is good from
//!    `goodMessages` messages with a spam ratio below a quarter of
//!    `badRatio`. Counts are compared with these thresholds in whole
//!    messages (rounded), so a count does not fall below a threshold
//!    seconds after it reached it because it decays. A free mail domain's
//!    reputation, good or bad, is never used: it says nothing about one of
//!    its millions of users.
//! 5. `REP_SPIKE` fires when the short-window rate is `spikeFactor` times
//!    the long-window rate before it, for a sender known for a week, and
//!    never for authenticated mail that says it is bulk or automated
//!    (rule 10).
//! 6. Analysing a message for a test records nothing.
//! 7. A delivered message counts per copy: one sender's presentation of
//!    one text ([`copy_id`]: digest, envelope sender, From, and the
//!    authenticated domain or, unauthenticated, the client network), its
//!    address and domain once however often it is presented, its network
//!    once per network that presented it (a DKIM-signed copy can be
//!    replayed from anywhere, so the network is a fact of the
//!    presentation, not of the copy). Each recipient's stored copy names
//!    what it received in a [`COPY_FIELD`] field ([`token`]): the
//!    organization's reference to the copy, the presenting network, the
//!    copy's identity (masked), when it was delivered, and a MAC over all
//!    four, the organization and the message's digest. It only
//!    verifies for that organization and in that message; a report finds
//!    its copy through it alone, never by deriving it again from other
//!    header fields (which the client writes, or which change once
//!    stored), and reaches the network that presented that stored copy.

use crate::catalog;
use crate::engine::{BoxFuture, Failure, Hit, Input, Kind, Output, Purpose, SpamAnalyzer};
use crate::settings::Reputation;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

pub const DAY: i64 = 86_400;
/// The half-life of the short counter `REP_SPIKE` compares.
pub const SHORT_HALF_LIFE_DAYS: f64 = 1.0;
/// A sender known for less than this has no usual rate to compare with.
pub const SPIKE_MIN_AGE_DAYS: f64 = 7.0;
/// `REP_GOOD` needs a spam ratio below this share of `badRatio`.
pub const GOOD_RATIO_SHARE: f64 = 0.25;
/// Values below this are zero, and so is anything older than this many
/// half-lives. The SQL function `spam_decay` (migration 0032) does the
/// same, so the database never underflows.
pub const NEGLIGIBLE: f64 = 1e-9;
pub const MAX_HALF_LIVES: f64 = 60.0;

/// The organization of the counters only administrator training writes.
pub const GLOBAL: &str = "";

/// `value` as of `elapsed` seconds later. A negative `elapsed` (a clock
/// behind) leaves it unchanged: a counter never grows by waiting.
pub fn decay(value: f64, elapsed: i64, half_life_secs: f64) -> f64 {
    if elapsed <= 0 {
        return value;
    }
    let elapsed = elapsed as f64;
    if value.abs() < NEGLIGIBLE || elapsed > MAX_HALF_LIVES * half_life_secs {
        return 0.0;
    }
    value * (-elapsed / half_life_secs).exp2()
}

/// A counter `a` as of `ta` plus an update `b` made at `tb`, as of the
/// later of the two. Commutative and associative (rule 3), up to rounding.
pub fn combine(a: f64, ta: i64, b: f64, tb: i64, half_life_secs: f64) -> f64 {
    if tb >= ta {
        decay(a, tb - ta, half_life_secs) + b
    } else {
        a + decay(b, ta - tb, half_life_secs)
    }
}

pub fn half_life_secs(days: f64) -> f64 {
    days * DAY as f64
}

/// What a reputation key names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyKind {
    /// An authenticated address, lower case.
    Address,
    /// An authenticated domain, lower case.
    Domain,
    /// The client's network: `/24` for IPv4, `/64` for IPv6.
    Ip,
}

impl KeyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            KeyKind::Address => "address",
            KeyKind::Domain => "domain",
            KeyKind::Ip => "ip",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "address" => Some(KeyKind::Address),
            "domain" => Some(KeyKind::Domain),
            "ip" => Some(KeyKind::Ip),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Key {
    pub kind: KeyKind,
    pub value: String,
}

impl Key {
    pub fn address(address: &str) -> Self {
        Self {
            kind: KeyKind::Address,
            value: address.trim().to_lowercase(),
        }
    }

    /// In ASCII (IDNA) when it is a valid domain name, so a key typed in
    /// Unicode finds the counters of mail that spelled it in ASCII.
    pub fn domain(domain: &str) -> Self {
        let domain = domain.trim().trim_end_matches('.');
        Self {
            kind: KeyKind::Domain,
            value: crate::url::normalize_domain(domain).unwrap_or_else(|| domain.to_lowercase()),
        }
    }

    pub fn ip(ip: IpAddr) -> Self {
        Self {
            kind: KeyKind::Ip,
            value: ip_prefix(ip),
        }
    }

    /// A key typed by an administrator, normalised as the analyzer makes
    /// it: an address or a domain in lower case, an IP address or network
    /// as its prefix. `None` when it is not one.
    pub fn parse(kind: KeyKind, text: &str) -> Option<Self> {
        let text = text.trim();
        match kind {
            KeyKind::Address => {
                let (local, domain) = text.rsplit_once('@')?;
                (!local.is_empty() && !domain.is_empty() && text.len() <= 254)
                    .then(|| Self::address(text))
            }
            KeyKind::Domain => {
                let domain = crate::url::normalize_domain(text)?;
                Some(Self::domain(&domain))
            }
            KeyKind::Ip => {
                let address = text.split('/').next()?;
                Some(Self::ip(address.parse().ok()?))
            }
        }
    }
}

/// The network a client address is judged by: `/24` for IPv4 (and IPv4
/// mapped into IPv6), `/64` for IPv6.
pub fn ip_prefix(ip: IpAddr) -> String {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let net = std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0);
            format!("{net}/64")
        }
    }
}

/// One key's counters, as stored: each value as of `updated_at`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Counters {
    /// Messages delivered (decayed with `halfLifeDays`).
    pub messages: f64,
    /// Spam and ham reports (the same).
    pub spam: f64,
    pub ham: f64,
    /// Messages delivered, decayed with [`SHORT_HALF_LIFE_DAYS`].
    pub short: f64,
    pub first_seen: i64,
    pub updated_at: i64,
}

impl Counters {
    /// The counters as of `now`. Reports may have made a value negative
    /// for a while (a correction subtracts); it reads as zero.
    pub fn at(&self, now: i64, settings: &Reputation) -> Counters {
        let long = half_life_secs(settings.half_life_days);
        let short = half_life_secs(SHORT_HALF_LIFE_DAYS);
        let elapsed = now - self.updated_at;
        Counters {
            messages: decay(self.messages, elapsed, long).max(0.0),
            spam: decay(self.spam, elapsed, long).max(0.0),
            ham: decay(self.ham, elapsed, long).max(0.0),
            short: decay(self.short, elapsed, short).max(0.0),
            first_seen: self.first_seen,
            updated_at: now.max(self.updated_at),
        }
    }

    /// The sum of two counters already decayed to the same moment.
    fn plus(&self, other: &Counters) -> Counters {
        Counters {
            messages: self.messages + other.messages,
            spam: self.spam + other.spam,
            ham: self.ham + other.ham,
            short: self.short + other.short,
            first_seen: self.first_seen.min(other.first_seen),
            updated_at: self.updated_at.max(other.updated_at),
        }
    }

    /// Times the sender was seen: messages, or reports when there were more
    /// (a sender known from training files only).
    pub fn observed(&self) -> f64 {
        self.messages.max(self.spam + self.ham).max(0.0)
    }

    pub fn spam_ratio(&self) -> f64 {
        let observed = self.observed();
        if observed <= 0.0 {
            0.0
        } else {
            (self.spam / observed).clamp(0.0, 1.0)
        }
    }

    pub fn is_bad(&self, settings: &Reputation) -> bool {
        whole(self.observed()) >= settings.min_messages && self.spam_ratio() >= settings.bad_ratio
    }

    pub fn is_good(&self, settings: &Reputation) -> bool {
        whole(self.messages) >= settings.good_messages
            && self.spam_ratio() < settings.bad_ratio * GOOD_RATIO_SHARE
    }

    /// How many times its usual rate the sender sends now, when that is a
    /// spike (rule 5).
    pub fn spike(&self, now: i64, settings: &Reputation) -> Option<f64> {
        let age_days = (now - self.first_seen) as f64 / DAY as f64;
        if age_days < SPIKE_MIN_AGE_DAYS {
            return None;
        }
        if whole(self.short) < (2.0 * settings.min_messages).max(10.0) {
            return None;
        }
        // How many days of sending a decayed counter of this age holds.
        let window = |half_life: f64| {
            half_life / std::f64::consts::LN_2 * (1.0 - (-age_days / half_life).exp2())
        };
        let long_window = window(settings.half_life_days);
        let short_window = window(SHORT_HALF_LIFE_DAYS);
        let recent = self.short / short_window;
        let before_window = (long_window - short_window).max(1.0);
        let before = ((self.messages - self.short).max(0.0) / before_window).max(1.0 / long_window);
        let factor = recent / before;
        (factor >= settings.spike_factor).then_some(factor)
    }
}

/// Which sender's copy of which message a presentation is: the message's
/// digest (SHA-256 of its Message-ID and whole body) with the envelope
/// sender, the From author and either the authenticated domain or, for an
/// unauthenticated copy, the client's network ([`ip_prefix`]). A sending
/// server retrying after a temporary failure presents the same copy: it
/// keeps all of them, and an authenticated sender may retry from another
/// network (a spoofer cannot authenticate as it, so the network adds
/// nothing). Other senders sending the same text, with or without the same
/// Message-ID, present other copies, each counted for its own sender
/// (docs/spam-engine.md rules 9, 10).
pub fn copy_id(
    digest: &[u8; 32],
    mail_from: &str,
    client_ip: Option<IpAddr>,
    author: Option<&str>,
    authenticated_domain: Option<&str>,
) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"rp-spam copy\0");
    hash.update(digest);
    // The engine's own string: every presentation of a copy gets the same.
    let origin = match authenticated_domain {
        Some(domain) => format!("auth:{domain}"),
        None => format!("net:{}", client_ip.map(ip_prefix).unwrap_or_default()),
    };
    for part in [
        mail_from.trim().to_lowercase(),
        author.unwrap_or_default().trim().to_lowercase(),
        origin,
    ] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    hash.finalize().into()
}

/// The copy an analysed message is ([`copy_id`]).
pub fn copy_of(input: &Input) -> [u8; 32] {
    copy_id(
        &input.view.digest,
        &input.envelope.mail_from,
        input.envelope.client_ip,
        input.view.author().and_then(|a| a.address.as_deref()),
        input
            .authenticated_domain
            .as_deref()
            .filter(|d| !d.trim().is_empty()),
    )
}

/// The `X-Spam-Copy` token (rule 7): pure functions, so the store, the
/// trainer and the model test share one definition.
///
/// A token is written at delivery, once per recipient organization, and
/// names everything a report of the stored message may use, fixed then:
///
/// 1. the organization's reference to the copy (what its delivery records
///    are keyed by);
/// 2. the presenting network, as the organization names it;
/// 3. the copy's identity without any organization ([`identity`]: what
///    every report claims, per reporter), masked with the reference (which
///    binds the organization) so tokens of two organizations cannot be
///    linked;
/// 4. when the presentation was delivered (Unix seconds): a report that
///    finds no delivery record can tell one not written yet from one
///    purged;
/// 5. a MAC over all four, the organization and the message's digest.
///
/// Nothing a report needs is parsed or looked up again later, so a copy
/// is the same copy on every node, after any rename and once its delivery
/// records are gone.
pub mod token {
    use sha2::{Digest, Sha256};

    /// Bytes of each keyed part of a token: reference, network, identity,
    /// tag. The delivery time is 8.
    pub const PART_BYTES: usize = 16;

    /// What a verified token names.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Named {
        /// The organization's reference to the copy.
        pub reference: [u8; PART_BYTES],
        /// The presenting network, as the organization names it.
        pub network: [u8; PART_BYTES],
        /// The copy's identity, the same in every organization.
        pub identity: [u8; PART_BYTES],
        /// When the presentation was delivered, Unix seconds.
        pub delivered: i64,
    }

    /// HMAC-SHA-256 (RFC 2104) with a 32-byte key.
    pub fn hmac(key: &[u8; 32], message: &[&[u8]]) -> [u8; 32] {
        let mut inner = Sha256::new();
        let mut outer = Sha256::new();
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for (i, byte) in key.iter().enumerate() {
            ipad[i] ^= byte;
            opad[i] ^= byte;
        }
        inner.update(ipad);
        for part in message {
            inner.update(part);
        }
        outer.update(opad);
        outer.update(inner.finalize());
        outer.finalize().into()
    }

    /// A keyed hash of labelled, length-prefixed parts, cut to 16 bytes.
    fn keyed(key: &[u8; 32], label: &str, parts: &[&[u8]]) -> [u8; PART_BYTES] {
        let lengths: Vec<[u8; 8]> = parts
            .iter()
            .map(|p| (p.len() as u64).to_be_bytes())
            .collect();
        let mut message: Vec<&[u8]> = vec![label.as_bytes(), &[0]];
        for (part, length) in parts.iter().zip(&lengths) {
            message.push(length);
            message.push(part);
        }
        let mut out = [0u8; PART_BYTES];
        out.copy_from_slice(&hmac(key, &message)[..PART_BYTES]);
        out
    }

    /// The organization's reference to a copy: what its delivery records
    /// are keyed by. Another organization's reference to the same copy
    /// differs, so tokens of two organizations cannot be linked.
    pub fn reference(key: &[u8; 32], copy: &[u8; 32], org: &str) -> [u8; PART_BYTES] {
        keyed(key, "copy reference", &[copy, org.as_bytes()])
    }

    /// The copy's identity without an organization ([`super::copy_id`],
    /// keyed): the same in every organization and on every node.
    pub fn identity(key: &[u8; 32], copy: &[u8; 32]) -> [u8; PART_BYTES] {
        keyed(key, "copy identity", &[copy])
    }

    /// What the identity is masked with in the organization's token: the
    /// reference binds the organization already.
    fn mask(key: &[u8; 32], reference: &[u8]) -> [u8; PART_BYTES] {
        keyed(key, "copy identity mask", &[reference])
    }

    fn xor(a: &[u8; PART_BYTES], b: &[u8; PART_BYTES]) -> [u8; PART_BYTES] {
        let mut out = *a;
        for (o, b) in out.iter_mut().zip(b) {
            *o ^= b;
        }
        out
    }

    /// The presenting network as the organization names it, from its
    /// stored key; zeros for a presentation without one (it has no network
    /// key to find, and the MAC covers this part either way).
    pub fn network(key: &[u8; 32], ip_key: Option<&[u8]>, org: &str) -> [u8; PART_BYTES] {
        match ip_key {
            Some(ip) => keyed(key, "copy network", &[ip, org.as_bytes()]),
            None => [0; PART_BYTES],
        }
    }

    fn tag(
        key: &[u8; 32],
        reference: &[u8],
        network: &[u8],
        carried: &[u8],
        delivered: i64,
        org: &str,
        digest: &[u8; 32],
    ) -> [u8; PART_BYTES] {
        keyed(
            key,
            "copy tag",
            &[
                reference,
                network,
                carried,
                &delivered.to_be_bytes(),
                org.as_bytes(),
                digest,
            ],
        )
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unhex(text: &str) -> Option<[u8; PART_BYTES]> {
        if text.len() != 2 * PART_BYTES || !text.is_ascii() {
            return None;
        }
        let mut out = [0u8; PART_BYTES];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
        }
        Some(out)
    }

    /// `reference.network.identity.delivered.tag`, lower-case hexadecimal:
    /// the token of `copy` presented from `network` at `delivered`, for the
    /// organization `org`, in the message with `digest`.
    pub fn stamp(
        key: &[u8; 32],
        copy: &[u8; 32],
        network: &[u8; PART_BYTES],
        delivered: i64,
        org: &str,
        digest: &[u8; 32],
    ) -> String {
        let reference = reference(key, copy, org);
        let carried = xor(&identity(key, copy), &mask(key, &reference));
        let tag = tag(key, &reference, network, &carried, delivered, org, digest);
        format!(
            "{}.{}.{}.{}.{}",
            hex(&reference),
            hex(network),
            hex(&carried),
            hex(&delivered.to_be_bytes()),
            hex(&tag)
        )
    }

    /// What a token names, if it was made for `org` and the message with
    /// `digest`.
    pub fn verify(key: &[u8; 32], token: &str, org: &str, digest: &[u8; 32]) -> Option<Named> {
        let mut parts = token.trim().split('.');
        let mut part = || unhex(parts.next()?);
        let (reference, network, carried) = (part()?, part()?, part()?);
        let delivered = parts.next().and_then(unhex_time)?;
        let given = parts.next().and_then(unhex)?;
        if parts.next().is_some() {
            return None;
        }
        let expected = tag(key, &reference, &network, &carried, delivered, org, digest);
        // In constant time.
        let differ = expected
            .iter()
            .zip(&given)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        (differ == 0).then(|| Named {
            reference,
            network,
            identity: xor(&carried, &mask(key, &reference)),
            delivered,
        })
    }

    fn unhex_time(text: &str) -> Option<i64> {
        if text.len() != 16 || !text.is_ascii() {
            return None;
        }
        u64::from_str_radix(text, 16).ok().map(|t| t as i64)
    }
}

/// The header field that names, for one recipient, the copy it received
/// (rule 7): `X-Spam-Copy: <token>`. Incoming fields of that name are
/// removed with the other `X-Spam-*` fields, and a token only verifies
/// for the organization it was made for.
pub const COPY_FIELD: &str = "X-Spam-Copy";

/// The `X-Spam-Copy` field (with CRLF) to store with recipient `at`'s
/// copy, when the reputation analyzer recorded the delivery.
pub fn copy_field(analysis: &crate::engine::Analysis, at: usize) -> Option<String> {
    let facts = analysis
        .report(catalog::REPUTATION)?
        .output
        .facts
        .as_ref()?;
    let token = facts.get("copyFields")?.get(at)?.as_str()?;
    // Tokens are lower-case hexadecimal and dots; anything else is no
    // token of ours.
    token
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .then(|| format!("{COPY_FIELD}: {token}\r\n"))
}

/// A decayed count in whole messages, for thresholds (rule 4).
fn whole(count: f64) -> f64 {
    count.round()
}

/// What the analyzer asks the store.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Lookup {
    pub keys: Vec<Key>,
    /// The recipients' organizations and [`GLOBAL`].
    pub orgs: Vec<String>,
    /// Whether the recipients know the sender, when the message is
    /// authenticated for its address.
    pub relations: Option<Relations>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Relations {
    pub address: String,
    pub accounts: Vec<String>,
    pub contacts: bool,
    pub correspondents: bool,
}

/// What the store answers.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Found {
    /// `(organization, key, counters)` of every key that has counters.
    pub counters: Vec<(String, Key, Counters)>,
    /// Accounts with the sender in one of their address books.
    pub contacts: Vec<String>,
    /// Accounts that sent mail to the sender.
    pub correspondents: Vec<String>,
}

/// One delivered message, for the counters of its keys in each
/// organization it went to.
#[derive(Clone, Debug, PartialEq)]
pub struct Sighting {
    /// The recipients' organizations; never empty.
    pub orgs: Vec<String>,
    /// Which sender's copy of which message this is ([`copy_id`]): the
    /// store remembers which keys a delivered copy had, so a report of it
    /// later reaches that sender and nothing its header fields claim, and
    /// a copy presented again (a retry after a temporary failure) counts
    /// once.
    pub copy: [u8; 32],
    pub keys: Vec<Key>,
    pub at: i64,
    /// `reputation.halfLifeDays` of the settings the message was analysed
    /// with, which the counters decay by.
    pub half_life_days: f64,
}

/// Where the counters live (`rp-mail` over the store).
pub trait ReputationData: Send + Sync + 'static {
    /// Counters of the keys in the organizations, and the relations asked
    /// for; one or two queries.
    fn lookup<'a>(&'a self, lookup: &'a Lookup) -> BoxFuture<'a, Result<Found, String>>;
    /// Counts a delivered message; buffered, never waits.
    fn sighting(&self, sighting: Sighting);
    /// The token naming, in the [`COPY_FIELD`] of the organization `org`'s
    /// stored copies, the copy `copy` as presented from `network` at
    /// `delivered` in the message with `digest` (rule 7, [`token`]).
    /// `None`: reports of it reach no sender.
    fn stamp(
        &self,
        copy: &[u8; 32],
        network: Option<&Key>,
        delivered: i64,
        org: &str,
        digest: &[u8; 32],
    ) -> Option<String> {
        let _ = (copy, network, delivered, org, digest);
        None
    }
}

/// The time, Unix seconds; injectable for tests.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    })
}

/// Who sent the message, as far as reputation may know (rule 1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sender {
    /// The From address, when the message is authenticated for its domain.
    pub address: Option<String>,
    /// The authenticated domain.
    pub domain: Option<String>,
    pub ip: Option<IpAddr>,
    /// The From address and domain, authenticated or not: for
    /// `FIRST_TIME_SENDER` only.
    pub claimed_address: Option<String>,
    pub claimed_domain: Option<String>,
    /// Authenticated and says it is a list, bulk or a machine's (rule 10).
    pub bulk: bool,
}

impl Sender {
    pub fn of(input: &Input) -> Self {
        let author = input.view.author();
        let claimed_address = author
            .and_then(|a| a.address.as_deref())
            .filter(|a| a.contains('@'))
            .map(|a| a.to_lowercase());
        let claimed_domain = author.and_then(|a| a.domain()).map(|d| d.to_lowercase());
        let domain = input
            .authenticated_domain
            .as_deref()
            .map(|d| d.trim_end_matches('.').to_lowercase())
            .filter(|d| !d.is_empty());
        let address = match (&domain, &claimed_domain) {
            (Some(domain), Some(claimed)) if domain == claimed => claimed_address.clone(),
            _ => None,
        };
        let bulk = domain.is_some() && (input.view.is_bulk() || input.view.is_automated());
        Self {
            address,
            domain,
            ip: input.envelope.client_ip,
            claimed_address,
            claimed_domain,
            bulk,
        }
    }

    pub fn authenticated(&self) -> bool {
        self.domain.is_some()
    }

    /// The keys whose counters the message reads and adds to.
    pub fn keys(&self) -> Vec<Key> {
        let mut keys = Vec::new();
        if let Some(address) = &self.address {
            keys.push(Key::address(address));
        }
        if let Some(domain) = &self.domain {
            keys.push(Key::domain(domain));
        }
        if let Some(ip) = self.ip {
            keys.push(Key::ip(ip));
        }
        keys
    }

    /// The keys only `FIRST_TIME_SENDER` reads.
    fn claimed_keys(&self) -> Vec<Key> {
        let mut keys = Vec::new();
        if let Some(address) = &self.claimed_address {
            keys.push(Key::address(address));
        }
        if let Some(domain) = &self.claimed_domain {
            keys.push(Key::domain(domain));
        }
        keys
    }
}

/// The recipient's organization, if it has one (rule 2).
fn org_of(recipient: &crate::engine::Recipient) -> Option<String> {
    recipient.org.clone().filter(|org| !org.is_empty())
}

/// The question for the store about this message.
pub fn lookup(input: &Input, sender: &Sender) -> Lookup {
    let settings = &input.settings.reputation;
    let mut keys: BTreeSet<Key> = sender.keys().into_iter().collect();
    keys.extend(sender.claimed_keys());
    let mut orgs: BTreeSet<String> = input
        .envelope
        .recipients
        .iter()
        .filter_map(org_of)
        .collect();
    orgs.insert(GLOBAL.to_owned());
    let relations = sender
        .address
        .as_ref()
        .filter(|_| settings.use_contacts || settings.use_correspondents)
        .map(|address| Relations {
            address: address.clone(),
            accounts: input
                .envelope
                .recipients
                .iter()
                .filter_map(|r| r.account.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            contacts: settings.use_contacts,
            correspondents: settings.use_correspondents,
        })
        .filter(|r| !r.accounts.is_empty());
    Lookup {
        keys: keys.into_iter().collect(),
        orgs: orgs.into_iter().collect(),
        relations,
    }
}

/// What the message adds to the counters (rule 1: unauthenticated mail
/// only to its IP's).
pub fn sighting(input: &Input, sender: &Sender, now: i64) -> Option<Sighting> {
    let keys = sender.keys();
    let orgs: BTreeSet<String> = input
        .envelope
        .recipients
        .iter()
        .filter_map(org_of)
        .collect();
    if keys.is_empty() || orgs.is_empty() {
        return None;
    }
    Some(Sighting {
        orgs: orgs.into_iter().collect(),
        copy: copy_of(input),
        keys,
        at: now,
        half_life_days: input.settings.reputation.half_life_days,
    })
}

/// The hits for every recipient, from what the store found.
pub fn judge(input: &Input, sender: &Sender, found: &Found, now: i64) -> Output {
    let settings = &input.settings.reputation;
    let free_mail = |domain: &str| {
        input
            .settings
            .phishing
            .free_mail_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(domain))
    };
    // Decayed counters by (organization, key).
    let mut table: BTreeMap<(&str, &Key), Counters> = BTreeMap::new();
    for (org, key, counters) in &found.counters {
        let decayed = counters.at(now, settings);
        table
            .entry((org.as_str(), key))
            .and_modify(|c| *c = c.plus(&decayed))
            .or_insert(decayed);
    }
    let view = |org: &str, key: &Key| -> Option<Counters> {
        let own = table.get(&(org, key)).copied();
        let global = if org == GLOBAL {
            None
        } else {
            table.get(&(GLOBAL, key)).copied()
        };
        match (own, global) {
            (Some(a), Some(b)) => Some(a.plus(&b)),
            (a, b) => a.or(b),
        }
    };
    let address = sender.address.as_deref().map(Key::address);
    // A free mail domain is never judged (rule 4).
    let domain = sender
        .domain
        .as_deref()
        .filter(|d| !free_mail(d))
        .map(Key::domain);
    let ip = sender.ip.map(Key::ip);
    let claimed = sender.claimed_keys();

    let mut output = Output::default();
    let mut decisions = Vec::new();
    for (index, recipient) in input.envelope.recipients.iter().enumerate() {
        let org = org_of(recipient).unwrap_or_default();
        let get = |key: &Option<Key>| key.as_ref().and_then(|k| view(&org, k));
        let (a, d, i) = (get(&address), get(&domain), get(&ip));
        let mut hits = Vec::new();

        // Bad history: the authenticated sender's, else its network's.
        let bad = [(&a, &address), (&d, &domain)]
            .into_iter()
            .find_map(|(c, k)| c.filter(|c| c.is_bad(settings)).map(|c| (c, k)));
        if let Some((counters, key)) = bad {
            hits.push(
                Hit::new(
                    "REP_BAD",
                    "the authenticated sender has a history of spam reports",
                )
                .evidence(key.iter().map(|k| ratio_evidence(k, &counters))),
            );
        } else if let Some(counters) = i.filter(|c| c.is_bad(settings)) {
            hits.push(
                Hit::new(
                    "REP_IP_BAD",
                    "the sending network has a history of spam reports",
                )
                .evidence(ip.iter().map(|k| ratio_evidence(k, &counters))),
            );
        } else {
            let good = [(&a, &address), (&d, &domain)]
                .into_iter()
                .find_map(|(c, k)| c.filter(|c| c.is_good(settings)).map(|c| (c, k)));
            if let Some((counters, key)) = good {
                hits.push(
                    Hit::new(
                        "REP_GOOD",
                        "the authenticated sender has a good history here",
                    )
                    .evidence(key.iter().map(|k| ratio_evidence(k, &counters))),
                );
            }
        }

        if let Some(account) = recipient.account.as_ref().filter(|_| address.is_some()) {
            if settings.use_contacts && found.contacts.contains(account) {
                hits.push(Hit::new(
                    "KNOWN_CONTACT",
                    "the authenticated sender is in the recipient's contacts",
                ));
            }
            if settings.use_correspondents && found.correspondents.contains(account) {
                hits.push(Hit::new(
                    "CORRESPONDENT",
                    "the recipient has written to the authenticated sender",
                ));
            }
        }

        let seen = claimed.iter().any(|k| view(&org, k).is_some());
        if !claimed.is_empty() && !seen {
            hits.push(Hit::new(
                "FIRST_TIME_SENDER",
                "this organization has never seen the sender before",
            ));
        }

        if !sender.bulk {
            let spiking = [(&a, &address), (&d, &domain), (&i, &ip)]
                .into_iter()
                .filter(|(_, k)| k.is_some())
                .find(|(c, _)| c.is_some())
                .and_then(|(c, k)| c.and_then(|c| c.spike(now, settings)).map(|f| (f, k)));
            if let Some((factor, key)) = spiking {
                hits.push(
                    Hit::new("REP_SPIKE", "the sender suddenly sends far more than usual")
                        .evidence(
                            key.iter()
                                .map(|k| format!("{}: {factor:.0}x", k.kind.as_str())),
                        ),
                );
            }
        }

        decisions.push(json!({
            "recipient": index,
            "org": org,
            "rules": hits.iter().map(|h| h.rule.clone()).collect::<Vec<_>>(),
        }));
        output
            .scoped
            .extend(hits.into_iter().map(|hit| (index, hit)));
    }

    let mut keys = Vec::new();
    for ((org, key), counters) in &table {
        keys.push(json!({
            "kind": key.kind.as_str(),
            "key": key.value,
            "org": org,
            "messages": round(counters.messages),
            "spam": round(counters.spam),
            "ham": round(counters.ham),
            "short": round(counters.short),
            "spamRatio": round(counters.spam_ratio()),
            "firstSeen": counters.first_seen,
        }));
    }
    output.facts = Some(json!({
        "authenticated": sender.authenticated(),
        "keys": keys,
        "contacts": found.contacts.len(),
        "correspondents": found.correspondents.len(),
        "decisions": decisions,
    }));
    output
}

fn ratio_evidence(key: &Key, counters: &Counters) -> String {
    format!(
        "{}: {:.0} seen, {:.0}% spam",
        key.kind.as_str(),
        counters.observed(),
        counters.spam_ratio() * 100.0
    )
}

fn round(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

/// The reputation analyzer (Io).
pub struct ReputationAnalyzer {
    data: Arc<dyn ReputationData>,
    clock: Clock,
}

impl ReputationAnalyzer {
    pub fn new(data: Arc<dyn ReputationData>) -> Self {
        Self::with_clock(data, system_clock())
    }

    pub fn with_clock(data: Arc<dyn ReputationData>, clock: Clock) -> Self {
        Self { data, clock }
    }
}

impl SpamAnalyzer for ReputationAnalyzer {
    fn name(&self) -> &'static str {
        catalog::REPUTATION
    }

    fn kind(&self) -> Kind {
        Kind::Io
    }

    fn analyze<'a>(&'a self, input: &'a Input) -> BoxFuture<'a, Result<Output, Failure>> {
        Box::pin(async move {
            if input.envelope.recipients.is_empty() {
                return Err(Failure::Skipped("no recipients".into()));
            }
            let now = (self.clock)();
            let sender = Sender::of(input);
            let question = lookup(input, &sender);
            let found = if question.keys.is_empty() && question.relations.is_none() {
                Found::default()
            } else {
                self.data.lookup(&question).await.map_err(Failure::Error)?
            };
            let mut output = judge(input, &sender, &found, now);
            if input.purpose == Purpose::Delivery
                && let Some(sighting) = sighting(input, &sender, now)
            {
                // Rule 7: each recipient of an organization (the sighting is
                // recorded for every one) gets the token of its copy as
                // presented from this network, in this message.
                let network = sighting.keys.iter().find(|k| k.kind == KeyKind::Ip);
                let fields: Vec<Option<String>> = input
                    .envelope
                    .recipients
                    .iter()
                    .map(|r| {
                        let org = org_of(r)?;
                        self.data.stamp(
                            &sighting.copy,
                            network,
                            sighting.at,
                            &org,
                            &input.view.digest,
                        )
                    })
                    .collect();
                self.data.sighting(sighting);
                if let Some(facts) = output.facts.as_mut() {
                    facts["copyFields"] = json!(fields);
                }
            }
            Ok(output)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Envelope, Recipient};
    use crate::message::MessageView;
    use crate::settings::{Limits, Settings};
    use rp_antispam::AuthResults;
    use std::sync::Mutex;

    const NOW: i64 = 1_800_000_000;

    #[test]
    fn decay_halves_per_half_life_and_never_grows() {
        let hl = half_life_secs(30.0);
        assert!((decay(8.0, 30 * DAY, hl) - 4.0).abs() < 1e-9);
        assert_eq!(decay(8.0, -DAY, hl), 8.0);
        assert_eq!(decay(8.0, 61 * 30 * DAY, hl), 0.0);
        assert_eq!(decay(1e-12, DAY, hl), 0.0);
    }

    #[test]
    fn combining_is_order_independent() {
        let hl = half_life_secs(2.0);
        let events = [(1.0, 100), (3.0, 90_000), (-1.0, 50), (2.0, 400_000)];
        let fold = |order: &[usize]| {
            let (mut v, mut t) = (0.0, i64::MIN / 2);
            for &i in order {
                let (b, tb) = events[i];
                v = combine(v, t, b, tb, hl);
                t = t.max(tb);
            }
            (v, t)
        };
        let reference = fold(&[0, 1, 2, 3]);
        for order in [[3, 2, 1, 0], [1, 3, 0, 2], [2, 0, 3, 1]] {
            let (v, t) = fold(&order);
            assert_eq!(t, reference.1);
            assert!((v - reference.0).abs() < 1e-9, "{v} {}", reference.0);
        }
    }

    #[test]
    fn hmac_meets_rfc_4231() {
        let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
        let mut key = [0u8; 32];
        key[..20].copy_from_slice(&[0x0b; 20]);
        assert_eq!(
            hex(&token::hmac(&key, &[b"Hi There"])),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(b"Jefe");
        assert_eq!(
            hex(&token::hmac(&key, &[b"what do ya want ", b"for nothing?"])),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn a_token_verifies_only_whole_for_its_organization_and_message() {
        let key = [7u8; 32];
        let copy = [1u8; 32];
        let digest = [2u8; 32];
        let reference = token::reference(&key, &copy, "o");
        let network = token::network(&key, Some(b"net"), "o");
        let delivered = 1_800_000_123;
        let made = token::stamp(&key, &copy, &network, delivered, "o", &digest);
        let identity = token::identity(&key, &copy);
        assert_eq!(
            token::verify(&key, &made, "o", &digest),
            Some(token::Named {
                reference,
                network,
                identity,
                delivered,
            })
        );
        assert_eq!(token::verify(&key, &made, "p", &digest), None);
        assert_eq!(token::verify(&key, &made, "o", &[3; 32]), None);
        // Another organization's reference to the same copy differs, and
        // so does every part its token shows; the identity it names is
        // the same.
        assert_ne!(token::reference(&key, &copy, "p"), reference);
        let theirs = token::stamp(&key, &copy, &network, delivered, "p", &digest);
        let shown = |t: &str| t.split('.').map(str::to_owned).collect::<Vec<_>>();
        assert_ne!(shown(&theirs)[2], shown(&made)[2]);
        assert_eq!(
            token::verify(&key, &theirs, "p", &digest).unwrap().identity,
            identity
        );
        assert_ne!(token::identity(&key, &[9; 32]), identity);
        // Every part is covered by the tag.
        for i in 0..4 {
            let mut parts = shown(&made);
            let flipped = if parts[i].starts_with('0') { "1" } else { "0" };
            parts[i].replace_range(0..1, flipped);
            assert_eq!(
                token::verify(&key, &parts.join("."), "o", &digest),
                None,
                "part {i}"
            );
        }
        let (front, tag) = made.rsplit_once('.').unwrap();
        for broken in [
            format!("{front}."),
            format!("{front}.{}", &tag[..30]),
            format!("{front}.{tag}00"),
            format!("{made}.00"),
            front.to_owned(),
            String::new(),
            format!("{front}.{}", "0".repeat(32)),
        ] {
            assert_eq!(token::verify(&key, &broken, "o", &digest), None, "{broken}");
        }
    }

    #[test]
    fn copy_fields_carry_only_token_characters() {
        let report = |fields: serde_json::Value| crate::engine::Report {
            analyzer: catalog::REPUTATION,
            status: crate::engine::Status::Ok,
            duration_ms: 0.0,
            output: Output {
                facts: Some(json!({ "copyFields": fields })),
                ..Output::default()
            },
        };
        let analysis = crate::engine::Analysis {
            view: Arc::new(MessageView::default()),
            reports: vec![report(json!(["ab.cd.ef", "ab\r\nX-Evil: 1", null]))],
            settings: Arc::new(Settings::default()),
            revision: 1,
            elapsed: std::time::Duration::ZERO,
        };
        assert_eq!(
            copy_field(&analysis, 0).as_deref(),
            Some("X-Spam-Copy: ab.cd.ef\r\n")
        );
        assert_eq!(copy_field(&analysis, 1), None);
        assert_eq!(copy_field(&analysis, 2), None);
        assert_eq!(copy_field(&analysis, 3), None);
    }

    #[test]
    fn prefixes_and_keys() {
        assert_eq!(ip_prefix("192.0.2.77".parse().unwrap()), "192.0.2.0/24");
        assert_eq!(
            ip_prefix("::ffff:192.0.2.77".parse().unwrap()),
            "192.0.2.0/24"
        );
        assert_eq!(
            ip_prefix("2001:db8:1:2:3:4:5:6".parse().unwrap()),
            "2001:db8:1:2::/64"
        );
        assert_eq!(
            Key::parse(KeyKind::Ip, "192.0.2.1/24"),
            Some(Key::ip("192.0.2.9".parse().unwrap()))
        );
        assert_eq!(
            Key::parse(KeyKind::Address, " Ana@Example.ORG "),
            Some(Key::address("ana@example.org"))
        );
        assert_eq!(Key::parse(KeyKind::Address, "nobody"), None);
        assert_eq!(
            Key::parse(KeyKind::Domain, "Example.ORG."),
            Some(Key::domain("example.org"))
        );
        assert_eq!(Key::parse(KeyKind::Ip, "not an ip"), None);
    }

    #[test]
    fn thresholds() {
        let settings = Reputation::default();
        let counters = |messages: f64, spam: f64| Counters {
            messages,
            spam,
            ..Counters::default()
        };
        assert!(counters(10.0, 3.0).is_bad(&settings));
        assert!(!counters(4.0, 4.0).is_bad(&settings), "too few");
        // Known only from reports: five spam reports are five sightings.
        assert!(counters(0.0, 5.0).is_bad(&settings));
        assert!(counters(20.0, 1.0).is_good(&settings));
        assert!(!counters(20.0, 2.0).is_good(&settings), "10% spam");
        assert!(!counters(19.0, 0.0).is_good(&settings));
        // Whole messages: five reports that decayed for an hour are still
        // five; four and a half are not.
        let hour = |c: Counters| {
            Counters {
                updated_at: -3600,
                ..c
            }
            .at(0, &settings)
        };
        assert!(hour(counters(0.0, 5.0)).is_bad(&settings));
        assert!(!counters(0.0, 4.4).is_bad(&settings));
        assert!(hour(counters(20.0, 0.0)).is_good(&settings));
        assert!(!counters(19.4, 0.0).is_good(&settings));
        // A spike needs ten recent messages, in whole messages too.
        let spiking = |short: f64| Counters {
            messages: 12.0,
            short,
            first_seen: -100 * DAY,
            ..Counters::default()
        };
        assert!(spiking(10.0).spike(0, &settings).is_some());
        assert!(spiking(9.4).spike(0, &settings).is_none());
    }

    #[test]
    fn spikes_need_history_and_a_burst() {
        let settings = Reputation::default();
        // Ten messages a day for sixty days, steady.
        let mut steady = Counters {
            first_seen: NOW - 60 * DAY,
            updated_at: NOW - 60 * DAY,
            ..Counters::default()
        };
        let (long, short) = (half_life_secs(30.0), half_life_secs(1.0));
        for day in 0..60 {
            let at = NOW - (60 - day) * DAY;
            steady.messages = combine(steady.messages, steady.updated_at, 10.0, at, long);
            steady.short = combine(steady.short, steady.updated_at, 10.0, at, short);
            steady.updated_at = at;
        }
        let steady_now = steady.at(NOW, &settings);
        assert_eq!(steady_now.spike(NOW, &settings), None);
        // Then 500 today.
        let mut burst = steady_now;
        burst.messages += 500.0;
        burst.short += 500.0;
        let factor = burst.spike(NOW, &settings).unwrap();
        assert!(factor >= 10.0, "{factor}");
        // The same burst from a sender first seen two days ago is no spike.
        let young = Counters {
            first_seen: NOW - 2 * DAY,
            ..burst
        };
        assert_eq!(young.spike(NOW, &settings), None);
    }

    // --- the analyzer ---------------------------------------------------

    #[derive(Default)]
    struct FakeData {
        found: Found,
        lookups: Mutex<Vec<Lookup>>,
        sightings: Mutex<Vec<Sighting>>,
    }

    impl ReputationData for FakeData {
        fn lookup<'a>(&'a self, lookup: &'a Lookup) -> BoxFuture<'a, Result<Found, String>> {
            self.lookups.lock().unwrap().push(lookup.clone());
            Box::pin(async move { Ok(self.found.clone()) })
        }
        fn sighting(&self, sighting: Sighting) {
            self.sightings.lock().unwrap().push(sighting);
        }
    }

    fn input(from: &str, authenticated: Option<&str>, extra: &str, purpose: Purpose) -> Input {
        let raw = format!("From: {from}\r\nSubject: hi\r\n{extra}\r\nhello\r\n");
        let recipient = |n: usize, org: &str| Recipient {
            address: format!("u{n}@ours.test"),
            domain: "ours.test".into(),
            account: Some(format!("acct{n}")),
            org: Some(org.into()),
        };
        Input {
            view: Arc::new(MessageView::parse(raw.as_bytes(), &Limits::default())),
            raw: Arc::new(raw.into_bytes()),
            envelope: Envelope {
                client_ip: Some("198.51.100.20".parse().unwrap()),
                recipients: vec![recipient(0, "orgA"), recipient(1, "orgB")],
                ..Envelope::default()
            },
            auth: AuthResults::temp_error(),
            authenticated_domain: authenticated.map(str::to_owned),
            settings: Arc::new(Settings::default()),
            revision: 1,
            local_domains: Arc::new(vec!["ours.test".into()]),
            purpose,
        }
    }

    fn counters(messages: f64, spam: f64) -> Counters {
        Counters {
            messages,
            spam,
            ham: 0.0,
            short: 0.0,
            first_seen: NOW - 100 * DAY,
            updated_at: NOW,
        }
    }

    async fn run(data: FakeData, input: &Input) -> (Output, Arc<FakeData>) {
        let data = Arc::new(data);
        let analyzer = ReputationAnalyzer::with_clock(data.clone(), Arc::new(|| NOW));
        let output = analyzer.analyze(input).await.unwrap();
        (output, data)
    }

    fn rules(output: &Output, recipient: usize) -> Vec<&str> {
        output
            .scoped
            .iter()
            .filter(|(i, _)| *i == recipient)
            .map(|(_, h)| h.rule.as_ref())
            .collect()
    }

    #[tokio::test]
    async fn an_authenticated_sender_is_judged_per_organization() {
        let address = Key::address("bo@partner.test");
        let data = FakeData {
            found: Found {
                counters: vec![
                    ("orgA".into(), address.clone(), counters(30.0, 0.0)),
                    ("orgB".into(), address.clone(), counters(30.0, 12.0)),
                ],
                contacts: vec!["acct0".into()],
                correspondents: vec!["acct0".into(), "acct1".into()],
            },
            ..FakeData::default()
        };
        let input = input(
            "Bo <bo@partner.test>",
            Some("partner.test"),
            "",
            Purpose::Delivery,
        );
        let (output, data) = run(data, &input).await;
        assert_eq!(
            rules(&output, 0),
            ["REP_GOOD", "KNOWN_CONTACT", "CORRESPONDENT"]
        );
        assert_eq!(rules(&output, 1), ["REP_BAD", "CORRESPONDENT"]);
        let lookup = data.lookups.lock().unwrap()[0].clone();
        assert_eq!(lookup.orgs, ["", "orgA", "orgB"]);
        assert_eq!(
            lookup.relations.unwrap().accounts,
            ["acct0".to_owned(), "acct1".to_owned()]
        );
        let sightings = data.sightings.lock().unwrap().clone();
        assert_eq!(sightings.len(), 1);
        assert_eq!(sightings[0].keys.len(), 3);
        assert_eq!(sightings[0].orgs, ["orgA", "orgB"]);
    }

    #[tokio::test]
    async fn an_unauthenticated_message_gets_only_its_networks_reputation() {
        let address = Key::address("bo@partner.test");
        let domain = Key::domain("partner.test");
        let ip = Key::ip("198.51.100.20".parse().unwrap());
        let data = FakeData {
            found: Found {
                counters: vec![
                    ("orgA".into(), address.clone(), counters(50.0, 0.0)),
                    ("orgA".into(), domain.clone(), counters(50.0, 0.0)),
                    ("orgB".into(), ip.clone(), counters(10.0, 9.0)),
                ],
                // A store that answers what was not asked changes nothing.
                contacts: vec!["acct0".into()],
                correspondents: vec!["acct0".into()],
            },
            ..FakeData::default()
        };
        let input = input("Bo <bo@partner.test>", None, "", Purpose::Delivery);
        let (output, data) = run(data, &input).await;
        assert_eq!(rules(&output, 0), Vec::<&str>::new());
        assert_eq!(rules(&output, 1), ["REP_IP_BAD", "FIRST_TIME_SENDER"]);
        assert!(data.lookups.lock().unwrap()[0].relations.is_none());
        let sightings = data.sightings.lock().unwrap().clone();
        assert_eq!(sightings[0].keys, [ip]);
    }

    #[tokio::test]
    async fn an_address_of_another_domain_is_not_the_authenticated_sender() {
        // DKIM passed for the From domain, but the From names two authors:
        // only the domain is authenticated.
        let data = FakeData::default();
        let input = input(
            "a@partner.test, b@partner.test",
            Some("partner.test"),
            "",
            Purpose::Delivery,
        );
        let (_, data) = run(data, &input).await;
        let keys = data.lookups.lock().unwrap()[0].keys.clone();
        assert!(keys.iter().all(|k| k.kind != KeyKind::Address), "{keys:?}");
        // Authenticated for another domain than the From's: the From
        // address is neither judged nor counted, nor asked about.
        let data = FakeData {
            found: Found {
                counters: vec![(
                    "orgA".into(),
                    Key::address("bo@partner.test"),
                    counters(50.0, 0.0),
                )],
                contacts: vec!["acct0".into()],
                correspondents: vec!["acct0".into()],
            },
            ..FakeData::default()
        };
        let input = self::input("bo@partner.test", Some("relay.test"), "", Purpose::Delivery);
        let (output, data) = run(data, &input).await;
        assert_eq!(rules(&output, 0), Vec::<&str>::new());
        assert!(data.lookups.lock().unwrap()[0].relations.is_none());
        let sightings = data.sightings.lock().unwrap().clone();
        assert!(
            sightings[0].keys.iter().all(|k| k.kind != KeyKind::Address),
            "{sightings:?}"
        );
    }

    #[tokio::test]
    async fn an_organizations_counters_add_to_the_global_ones() {
        let address = Key::address("bo@partner.test");
        // Neither is bad alone: 10% spam here, 3 reports globally.
        let data = FakeData {
            found: Found {
                counters: vec![
                    ("orgA".into(), address.clone(), counters(10.0, 1.0)),
                    ("".into(), address.clone(), counters(0.0, 3.0)),
                ],
                ..Found::default()
            },
            ..FakeData::default()
        };
        let input = input("bo@partner.test", Some("partner.test"), "", Purpose::Test);
        let (output, _) = run(data, &input).await;
        assert_eq!(rules(&output, 0), ["REP_BAD"]);
        assert_eq!(rules(&output, 1), Vec::<&str>::new());
    }

    #[tokio::test]
    async fn recipients_without_an_organization_read_and_write_no_tenant() {
        let address = Key::address("bo@partner.test");
        let data = FakeData {
            found: Found {
                counters: vec![
                    ("orgA".into(), address.clone(), counters(10.0, 9.0)),
                    ("".into(), Key::domain("partner.test"), counters(30.0, 0.0)),
                ],
                ..Found::default()
            },
            ..FakeData::default()
        };
        let mut input = input(
            "bo@partner.test",
            Some("partner.test"),
            "",
            Purpose::Delivery,
        );
        for recipient in &mut input.envelope.recipients {
            recipient.org = None;
        }
        let (output, data) = run(data, &input).await;
        // Only the global counters: the good domain, not orgA's reports.
        assert_eq!(rules(&output, 0), ["REP_GOOD"]);
        assert_eq!(data.lookups.lock().unwrap()[0].orgs, [""]);
        assert!(data.sightings.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_free_mail_domain_is_never_judged() {
        let data = FakeData {
            found: Found {
                counters: vec![("orgA".into(), Key::domain("gmail.com"), counters(10.0, 9.0))],
                ..Found::default()
            },
            ..FakeData::default()
        };
        let input = input("y@gmail.com", Some("gmail.com"), "", Purpose::Test);
        let (output, _) = run(data, &input).await;
        assert_eq!(rules(&output, 0), Vec::<&str>::new());
    }

    #[tokio::test]
    async fn global_reports_count_for_everyone_and_free_mail_domains_never_vouch() {
        let domain = Key::domain("gmail.com");
        let data = FakeData {
            found: Found {
                counters: vec![
                    ("orgA".into(), domain.clone(), counters(100.0, 0.0)),
                    ("".into(), Key::address("x@gmail.com"), counters(0.0, 6.0)),
                ],
                ..Found::default()
            },
            ..FakeData::default()
        };
        let input = input("y@gmail.com", Some("gmail.com"), "", Purpose::Delivery);
        let (output, _) = run(data, &input).await;
        // y@ has no history; gmail.com's good history does not vouch for it.
        assert_eq!(rules(&output, 0), Vec::<&str>::new());
        let input2 = self::input("x@gmail.com", Some("gmail.com"), "", Purpose::Test);
        let data = FakeData {
            found: Found {
                counters: vec![("".into(), Key::address("x@gmail.com"), counters(0.0, 6.0))],
                ..Found::default()
            },
            ..FakeData::default()
        };
        let (output, data) = run(data, &input2).await;
        assert_eq!(rules(&output, 0), ["REP_BAD"]);
        assert_eq!(rules(&output, 1), ["REP_BAD"]);
        assert!(
            data.sightings.lock().unwrap().is_empty(),
            "a test records nothing"
        );
    }

    #[tokio::test]
    async fn bulk_mail_never_spikes() {
        let address = Key::address("news@shop.test");
        let mut spiking = counters(100.0, 0.0);
        spiking.short = 90.0;
        let found = Found {
            counters: vec![("orgA".into(), address.clone(), spiking)],
            ..Found::default()
        };
        let plain = input("news@shop.test", Some("shop.test"), "", Purpose::Test);
        let (output, _) = run(
            FakeData {
                found: found.clone(),
                ..FakeData::default()
            },
            &plain,
        )
        .await;
        assert!(rules(&output, 0).contains(&"REP_SPIKE"));
        let bulk = input(
            "news@shop.test",
            Some("shop.test"),
            "List-Unsubscribe: <mailto:u@shop.test>\r\n",
            Purpose::Test,
        );
        let (output, _) = run(
            FakeData {
                found,
                ..FakeData::default()
            },
            &bulk,
        )
        .await;
        assert!(!rules(&output, 0).contains(&"REP_SPIKE"));
        // Unauthenticated, a list header proves nothing: its network spikes.
        let ip = Key::ip("198.51.100.20".parse().unwrap());
        let found = Found {
            counters: vec![("orgA".into(), ip, spiking)],
            ..Found::default()
        };
        let unauthenticated = input(
            "news@shop.test",
            None,
            "List-Unsubscribe: <mailto:u@shop.test>\r\n",
            Purpose::Test,
        );
        let (output, _) = run(
            FakeData {
                found,
                ..FakeData::default()
            },
            &unauthenticated,
        )
        .await;
        assert!(rules(&output, 0).contains(&"REP_SPIKE"));
    }
}
