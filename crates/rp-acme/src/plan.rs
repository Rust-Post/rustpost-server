//! When to renew and what to order (docs/acme.md 4, 5.2): pure functions
//! of the settings, the persisted state, the served certificate and the
//! time. The controller calls them; it makes no decision of its own about
//! time.

use crate::{AcmeState, Phase, RenewalWindow, limits};
use rp_store::tls::{CertSource, StoredCertificate, TlsSettings};
use std::hash::{Hash, Hasher};

/// The longest the controller sleeps without looking again.
pub const MAX_IDLE: i64 = 3_600;
/// How long a name that failed validation (or whose DNS points
/// elsewhere) stays out before it is tried again by itself.
pub const LEFT_OUT_FOR: i64 = 86_400;
/// When to ask for the ARI window again without a `Retry-After`.
pub const ARI_RECHECK: i64 = 6 * 3_600;
/// The least time between two ARI lookups.
pub const ARI_MIN_RECHECK: i64 = 600;
/// After a failed ARI lookup.
pub const ARI_RETRY: i64 = 3_600;

pub const VALIDATION_FAILED: &str = "validation.failed";
/// The authority refused the identifier in an order (a subproblem of
/// `rejectedIdentifier`, `caa`, `unsupportedIdentifier`, ...).
pub const IDENTIFIER_REFUSED: &str = "identifier.refused";
pub const DNS_ELSEWHERE: &str = "dns.elsewhere";
pub const DNS_MISSING: &str = "dns.missing";
pub const DNS_FAILED: &str = "dns.failed";

/// A number in `0..=max` that depends only on its inputs, so servers
/// spread apart and a restart picks the same time again.
pub fn jitter(seed: &str, salt: i64, max: i64) -> i64 {
    if max <= 0 {
        return 0;
    }
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    seed.hash(&mut hasher);
    salt.hash(&mut hasher);
    (hasher.finish() % (max as u64 + 1)) as i64
}

/// The latest renewal time of a certificate (rule 11): when a third of
/// its lifetime is left, made earlier by up to 1 % of the lifetime so
/// that servers do not renew at the same minute.
pub fn renewal_floor(not_before: i64, not_after: i64, seed: &str) -> i64 {
    let lifetime = (not_after - not_before).max(0);
    not_after - lifetime / 3 - jitter(seed, not_after, lifetime / 100)
}

/// A time inside the ARI window, never in the past.
pub fn ari_pick(window: &RenewalWindow, seed: &str, now: i64) -> i64 {
    let span = (window.end - window.start).max(0);
    (window.start + jitter(seed, window.start, span)).max(now)
}

/// When the next ARI lookup is due after `window`.
pub fn ari_next_check(window: &RenewalWindow, now: i64) -> i64 {
    window
        .retry_after
        .unwrap_or(now + ARI_RECHECK)
        .max(now + ARI_MIN_RECHECK)
}

/// The names the certificate should hold before the preflight: the
/// hostname first, then the ticked names not left out.
pub fn desired_names(hostname: &str, settings: &TlsSettings, state: &AcmeState) -> Vec<String> {
    let hostname = hostname.to_ascii_lowercase();
    let mut names = vec![hostname.clone()];
    for name in &settings.names {
        let name = name.to_ascii_lowercase();
        if name != hostname && !state.left_out.contains_key(&name) && !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// The same set of names, whatever the order and case.
pub fn same_names(a: &[String], b: &[String]) -> bool {
    limits::name_set(a) == limits::name_set(b)
}

/// Brings a loaded state to the settings' epoch: a new epoch (the
/// administrator changed something) resets the failure backoff and the
/// names left out and drops the order of the old epoch; the counters and
/// a `rateLimited` wait are kept (rule 7). Also prunes the counters and
/// lets left-out names come back when their time is up.
pub fn normalize(state: &mut AcmeState, epoch: i64, directory: Option<&str>, now: i64) {
    if state.epoch != epoch {
        state.epoch = epoch;
        state.failures = 0;
        state.next_attempt = None;
        state.left_out.clear();
        state.last_error = None;
    }
    if state.order_epoch != Some(epoch) {
        clear_order(state);
    }
    limits::prune(&mut state.attempts, &mut state.issued, now);
    state
        .left_out
        .retain(|_, left| left.until.is_none_or(|until| until > now));
    // The rateLimited wait of each directory: the configured one's in
    // `rate_limited_until`, the others' kept aside for when the settings
    // name them again. None is longer than the cap.
    if state.rate_limited_directory.as_deref() != directory {
        if let (Some(other), Some(until)) = (
            state.rate_limited_directory.take(),
            state.rate_limited_until.take(),
        ) {
            let kept = state.rate_limited_elsewhere.entry(other).or_insert(until);
            *kept = (*kept).max(until);
        }
        if let Some(directory) = directory
            && let Some(until) = state.rate_limited_elsewhere.remove(directory)
        {
            state.rate_limited_until = Some(until);
            state.rate_limited_directory = Some(directory.to_string());
        }
    }
    if state.rate_limited_until.is_some_and(|t| t <= now) {
        state.rate_limited_until = None;
        state.rate_limited_directory = None;
    }
    if let Some(t) = state.rate_limited_until.as_mut() {
        *t = (*t).min(now + limits::RATE_LIMITED_MAX);
    }
    state.rate_limited_elsewhere.retain(|_, t| *t > now);
    for t in state.rate_limited_elsewhere.values_mut() {
        *t = (*t).min(now + limits::RATE_LIMITED_MAX);
    }
    while state.rate_limited_elsewhere.len() > RATE_LIMITED_DIRECTORIES {
        // The wait that ends first goes.
        let first = state
            .rate_limited_elsewhere
            .iter()
            .min_by_key(|(_, t)| **t)
            .map(|(d, _)| d.clone());
        if let Some(first) = first {
            state.rate_limited_elsewhere.remove(&first);
        }
    }
}

/// How many other directories' rateLimited waits the state keeps.
pub const RATE_LIMITED_DIRECTORIES: usize = 8;

/// Reads the stored state leniently: a field this version cannot read (a
/// newer version's value, after a rollback) takes its default, and the
/// others, the counters among them, are kept (rule 7).
pub fn parse_state(json: &str) -> AcmeState {
    if let Ok(state) = serde_json::from_str(json) {
        return state;
    }
    let Ok(serde_json::Value::Object(stored)) = serde_json::from_str::<serde_json::Value>(json)
    else {
        return AcmeState::default();
    };
    let mut kept = serde_json::Map::new();
    for (key, value) in stored {
        let mut one = serde_json::Map::new();
        one.insert(key.clone(), value.clone());
        if serde_json::from_value::<AcmeState>(serde_json::Value::Object(one)).is_ok() {
            kept.insert(key, value);
        }
    }
    serde_json::from_value(serde_json::Value::Object(kept)).unwrap_or_default()
}

/// Takes in an ACME certificate the state does not know: one this
/// controller installed whose following write was lost (the install
/// committed, the write failed). The install ended the order; the
/// certificate's directory is the one written before the install.
pub fn adopt(state: &mut AcmeState, cert: &StoredCertificate, seed: &str, now: i64) {
    if cert.source != CertSource::Acme || state.cert_generation >= Some(cert.generation) {
        return;
    }
    state.cert_generation = Some(cert.generation);
    state.cert_directory = state.install_directory.take();
    state.renew_for_generation = Some(cert.generation);
    state.renew_at = Some(renewal_floor(cert.not_before, cert.not_after, seed));
    state.ari_check_at = Some(now);
    state.failures = 0;
    state.next_attempt = None;
    state.last_error = None;
    state.phase = Phase::Idle;
    clear_order(state);
}

pub fn clear_order(state: &mut AcmeState) {
    state.order_url = None;
    state.order_epoch = None;
    state.order_names.clear();
    state.order_finalized = false;
    state.order_key_id = None;
}

/// Why a renewal is due.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reasons {
    /// No ACME certificate is served (none, the placeholder, an upload).
    pub no_certificate: bool,
    /// The key was switched (docs/acme.md 6).
    pub key: bool,
    /// The certificate came from another authority.
    pub directory: bool,
    /// The renewal time has come.
    pub time: bool,
    /// "Renew now".
    pub requested: bool,
}

impl Reasons {
    pub fn any(&self) -> bool {
        self.no_certificate || self.key || self.directory || self.time || self.requested
    }
}

/// What the controller should do now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub reasons: Reasons,
    /// The names before the preflight differ from the certificate's.
    pub names_changed: bool,
    pub ari_due: bool,
    /// The renewal time of the served certificate, if it is an ACME one.
    pub renew_at: Option<i64>,
    /// When to look again if nothing is done now.
    pub wake: i64,
    pub desired: Vec<String>,
}

impl Plan {
    pub fn work(&self) -> bool {
        self.reasons.any() || self.names_changed || self.ari_due
    }
}

/// The renewal time of `cert`: the one the state holds for this
/// generation (the controller stores it no later than the floor, rule 11),
/// else the floor.
pub fn renew_at(state: &AcmeState, cert: &StoredCertificate, seed: &str) -> i64 {
    // Every install writes the renewal time of its certificate (finish,
    // adopt), so a stored one belongs to the served certificate.
    state
        .renew_at
        .unwrap_or_else(|| renewal_floor(cert.not_before, cert.not_after, seed))
}

/// "Renew now" is pending: pressed, and no ACME certificate was installed
/// since (one that an attempt already under way installed answers it).
///
/// Times are whole seconds, so an install in the second of the press may
/// be before it or after it: it does not answer the press. Otherwise a
/// press right after an install would be lost; the other order costs one
/// more certificate, and only when a whole attempt fits in that second.
pub fn renewal_requested(settings: &TlsSettings, cert: Option<&StoredCertificate>) -> bool {
    settings
        .renew_requested_at
        .is_some_and(|at| cert.is_none_or(|c| c.source != CertSource::Acme || c.installed_at <= at))
}

/// Decides what is due. `state` is normalized to the settings' epoch.
pub fn plan(
    hostname: &str,
    settings: &TlsSettings,
    state: &AcmeState,
    cert: Option<&StoredCertificate>,
    current_key: Option<i64>,
    now: i64,
) -> Plan {
    let desired = desired_names(hostname, settings, state);
    let mut reasons = Reasons {
        requested: renewal_requested(settings, cert),
        ..Reasons::default()
    };
    let mut names_changed = false;
    let mut ari_due = false;
    let mut renew = None;
    let mut wake = now + MAX_IDLE;

    match cert.filter(|c| c.source == CertSource::Acme) {
        None => reasons.no_certificate = true,
        Some(cert) => {
            reasons.key = current_key.is_some_and(|id| id != cert.key_id);
            reasons.directory = state.cert_generation == Some(cert.generation)
                && state.cert_directory.is_some()
                && state.cert_directory != settings.directory_url;
            let at = renew_at(state, cert, hostname);
            reasons.time = now >= at;
            renew = Some(at);
            wake = wake.min(at);
            names_changed = !same_names(&desired, &cert.names);
            // ARI is asked of the directory that issued the certificate:
            // another directory knows nothing of it (and a renewal from
            // the configured one is due anyway).
            if let Some(check) = state.ari_check_at
                && state
                    .cert_directory
                    .as_ref()
                    .is_none_or(|d| Some(d) == settings.directory_url.as_ref())
            {
                ari_due = now >= check;
                wake = wake.min(check);
            }
        }
    }
    for left in state.left_out.values() {
        if let Some(until) = left.until {
            wake = wake.min(until);
        }
    }
    Plan {
        reasons,
        names_changed,
        ari_due,
        renew_at: renew,
        wake: wake.max(now),
        desired,
    }
}

/// The phase to show while waiting.
pub fn idle_phase(state: &AcmeState, now: i64) -> Phase {
    let waiting = state.next_attempt.is_some_and(|t| t > now)
        || state.rate_limited_until.is_some_and(|t| t > now);
    if waiting { Phase::Backoff } else { Phase::Idle }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LeftOut;
    use rp_store::tls::{ChallengeKind, KeyType};

    const DAY: i64 = 86_400;
    const NOW: i64 = 1_796_083_200;

    fn settings(names: &[&str]) -> TlsSettings {
        TlsSettings {
            source: CertSource::Acme,
            epoch: 3,
            directory_url: Some("https://acme.test/dir".into()),
            contact: None,
            eab: None,
            challenge: ChallengeKind::TlsAlpn01,
            key_type: KeyType::EcdsaP256,
            names: names.iter().map(|n| n.to_string()).collect(),
            renew_requested_at: None,
            updated_at: NOW,
        }
    }

    fn cert(names: &[&str], days: i64) -> StoredCertificate {
        StoredCertificate {
            generation: 7,
            source: CertSource::Acme,
            key_id: 1,
            chain_pem: String::new(),
            names: names.iter().map(|n| n.to_string()).collect(),
            not_before: NOW,
            not_after: NOW + days * DAY,
            installed_at: NOW,
        }
    }

    #[test]
    fn floor_is_a_third_left_or_a_little_earlier() {
        for days in [6, 45, 90] {
            let nb = NOW;
            let na = NOW + days * DAY;
            let floor = renewal_floor(nb, na, "mail.example.org");
            let lifetime = na - nb;
            assert!(floor <= na - lifetime / 3);
            assert!(floor >= na - lifetime / 3 - lifetime / 100);
        }
    }

    #[test]
    fn renew_at_is_the_stored_time_else_the_floor() {
        let c = cert(&["mail.example.org"], 90);
        let floor = renewal_floor(c.not_before, c.not_after, "mail.example.org");
        let mut state = AcmeState {
            renew_for_generation: Some(7),
            renew_at: Some(NOW + 5 * DAY),
            ..AcmeState::default()
        };
        assert_eq!(renew_at(&state, &c, "mail.example.org"), NOW + 5 * DAY);
        state.renew_at = None;
        assert_eq!(renew_at(&state, &c, "mail.example.org"), floor);
    }

    #[test]
    fn ari_pick_is_inside_the_window() {
        let window = RenewalWindow {
            start: NOW + DAY,
            end: NOW + 2 * DAY,
            retry_after: None,
        };
        let at = ari_pick(&window, "x", NOW);
        assert!(at >= window.start && at <= window.end);
        let past = RenewalWindow {
            start: NOW - 2 * DAY,
            end: NOW - DAY,
            retry_after: None,
        };
        assert_eq!(ari_pick(&past, "x", NOW), NOW);
        assert_eq!(ari_next_check(&window, NOW), NOW + ARI_RECHECK);
        let soon = RenewalWindow {
            retry_after: Some(NOW + 1),
            ..window
        };
        assert_eq!(ari_next_check(&soon, NOW), NOW + ARI_MIN_RECHECK);
    }

    #[test]
    fn plans() {
        let host = "mail.example.org";
        let s = settings(&["autoconfig.example.org"]);
        let state = AcmeState::default();

        let p = plan(host, &s, &state, None, None, NOW);
        assert!(p.reasons.no_certificate && p.work());
        assert_eq!(p.desired, vec![host, "autoconfig.example.org"]);

        let c = cert(&[host, "autoconfig.example.org"], 90);
        let p = plan(host, &s, &state, Some(&c), Some(1), NOW);
        assert!(!p.work(), "{p:?}");
        assert!(p.wake <= NOW + MAX_IDLE);

        let p = plan(host, &s, &state, Some(&c), Some(2), NOW);
        assert!(p.reasons.key);

        let p = plan(host, &s, &state, Some(&c), Some(1), NOW + 61 * DAY);
        assert!(p.reasons.time);

        let mut left = state.clone();
        left.left_out.insert(
            "autoconfig.example.org".into(),
            LeftOut {
                reason: VALIDATION_FAILED.into(),
                detail: None,
                since: NOW,
                until: Some(NOW + 100),
            },
        );
        let p = plan(host, &s, &left, Some(&c), Some(1), NOW);
        assert!(p.names_changed);
        assert_eq!(p.wake, NOW + 100);

        let mut requested = s.clone();
        requested.renew_requested_at = Some(NOW + 1);
        assert!(
            plan(host, &requested, &state, Some(&c), Some(1), NOW + 1)
                .reasons
                .requested
        );
        // A certificate installed since answers it.
        requested.renew_requested_at = Some(NOW - 1);
        assert!(
            !plan(host, &requested, &state, Some(&c), Some(1), NOW + 1)
                .reasons
                .requested
        );
        // One installed in the second of the press does not: the press may
        // have come just after it.
        requested.renew_requested_at = Some(NOW);
        assert!(
            plan(host, &requested, &state, Some(&c), Some(1), NOW + 1)
                .reasons
                .requested
        );

        let moved = AcmeState {
            cert_generation: Some(7),
            cert_directory: Some("https://other.test/dir".into()),
            ..AcmeState::default()
        };
        assert!(
            plan(host, &s, &moved, Some(&c), Some(1), NOW)
                .reasons
                .directory
        );

        let mut uploaded = c.clone();
        uploaded.source = CertSource::Uploaded;
        assert!(
            plan(host, &s, &state, Some(&uploaded), Some(1), NOW)
                .reasons
                .no_certificate
        );
    }

    #[test]
    fn normalize_resets_on_a_new_epoch() {
        let mut state = AcmeState {
            epoch: 2,
            failures: 3,
            next_attempt: Some(NOW + 100),
            rate_limited_until: Some(NOW + 100),
            order_url: Some("u".into()),
            order_epoch: Some(2),
            attempts: vec![NOW - 2 * DAY, NOW - 10],
            ..AcmeState::default()
        };
        normalize(&mut state, 3, None, NOW);
        assert_eq!(state.epoch, 3);
        assert_eq!(state.failures, 0);
        assert_eq!(state.next_attempt, None);
        assert_eq!(state.rate_limited_until, Some(NOW + 100));
        assert_eq!(state.order_url, None);
        assert_eq!(state.attempts, vec![NOW - 10]);
    }
}
