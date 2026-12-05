//! Recipient key lookup (docs/crypto.md 4.3): local users, the user's own
//! peer keys, contacts and the GAL, WKD of the recipient's domain, and
//! keys.openpgp.org, in that order. Every candidate is inspected; the
//! statuses are advice, the browser decides.

use crate::directory::{ContactKey, ContactOrigin, MEDIA_PGP_KEYS, MEDIA_PKIX_CERT};
use crate::fetch::{FetchError, Request};
use crate::types::*;
use crate::{
    Crypto, MAX_LOOKUP_ADDRESSES, MAX_LOOKUP_FINGERPRINTS, Refusal, Result, autocrypt_state,
    inspect, openpgp, peer_key, unix_now, wkd,
};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use rp_mail::RateLimiter;
use rp_store::Account;
use rp_store::crypto::LookupCacheRecord;
use std::collections::HashMap;

/// WKD and VKS answers (docs/crypto.md 2.4).
pub const MAX_REMOTE_KEY: usize = 256 * 1024;
const FOUND_TTL: i64 = 24 * 3600;
const NOT_FOUND_TTL: i64 = 4 * 3600;
const ERROR_TTL: i64 = 15 * 60;

/// What may stay unescaped in a URL path segment or query value.
const COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

enum Remote {
    Found(Vec<u8>, Option<String>),
    NotFound,
    Error(RemoteStatus),
}

/// The OpenPGP keys of a remote answer that bind `address` (or, by
/// fingerprint, that have it).
fn remote_candidates(
    data: &[u8],
    address: Option<&str>,
    fingerprint: Option<&str>,
    source: LookupSource,
    fetched_at: i64,
    now: i64,
) -> Vec<Candidate> {
    let Ok(certs) = openpgp::split(data) else {
        return Vec::new();
    };
    certs
        .iter()
        .filter_map(|cert| inspect(KeyKind::OpenPgp, cert, now).ok())
        .filter(|key| address.is_none_or(|a| key.info.binds(a)))
        .filter(|key| fingerprint.is_none_or(|f| key.fingerprint == f))
        .map(|key| Candidate {
            kind: KeyKind::OpenPgp,
            source,
            fingerprint: key.fingerprint,
            public: key.public,
            chain: Vec::new(),
            info: key.info,
            peer_key: None,
            verified: false,
            fetched_at: Some(fetched_at),
        })
        .collect()
}

fn peer_rank(key: &PeerKey) -> (bool, u8, std::cmp::Reverse<i64>) {
    let source = match key.source {
        PeerSource::Import => 0,
        PeerSource::Smime => 1,
        PeerSource::Autocrypt => 2,
        PeerSource::Lookup => 3,
    };
    (!key.verified, source, std::cmp::Reverse(key.last_seen_at))
}

impl Crypto {
    /// Candidates for each address, in the order of `addresses`.
    pub async fn lookup(
        &self,
        actor: &Account,
        addresses: &[String],
        kinds: &[KeyKind],
        remote: bool,
    ) -> Result<Vec<Lookup>> {
        if addresses.len() > MAX_LOOKUP_ADDRESSES {
            return Err(crate::CryptoError::Refused(Refusal::RequestTooLarge));
        }
        let kinds: Vec<KeyKind> = if kinds.is_empty() {
            vec![KeyKind::OpenPgp, KeyKind::Smime]
        } else {
            kinds.to_vec()
        };
        let now = unix_now();
        let settings = self.settings(actor).await?;
        let policy = self.policy().await?;
        let addresses: Vec<String> = addresses
            .iter()
            .map(|a| rp_core::normalize_address(a))
            .collect();

        // Step 3 asks the directory once for every address.
        let contacts: Option<Vec<ContactKey>> = match &self.directory {
            Some(directory) if !addresses.is_empty() => {
                match directory.keys_for(actor, &addresses).await {
                    Ok(keys) => Some(keys),
                    Err(error) => {
                        tracing::debug!(%error, "contacts unavailable for a key lookup");
                        None
                    }
                }
            }
            _ => None,
        };

        let mut out = Vec::with_capacity(addresses.len());
        for address in addresses {
            let mut lookup = Lookup {
                address: address.clone(),
                by_fingerprint: false,
                candidates: Vec::new(),
                wkd: RemoteStatus::Skipped,
                vks: RemoteStatus::Skipped,
                contacts: if contacts.is_some() {
                    ContactsStatus::Used
                } else {
                    ContactsStatus::Unavailable
                },
                autocrypt: None,
            };

            // 1. Local user: authoritative.
            let local = self.store.local_keys(&address).await?;
            if let Some(local) = &local {
                for key in &local.keys {
                    let key = crate::own_key(key.clone(), now);
                    if kinds.contains(&key.kind) && key.info.status(now) == KeyStatus::Active {
                        lookup.candidates.push(Candidate {
                            kind: key.kind,
                            source: LookupSource::Local,
                            fingerprint: key.fingerprint,
                            public: key.public,
                            chain: key.chain,
                            info: key.info,
                            peer_key: None,
                            verified: false,
                            fetched_at: None,
                        });
                    }
                }
            }

            // 2. The user's own peer keys.
            let mut peers: Vec<PeerKey> = self
                .store
                .peer_keys(actor.id, Some(&address))
                .await?
                .into_iter()
                .map(|r| peer_key(r, now))
                .filter(|k| kinds.contains(&k.kind))
                .collect();
            peers.sort_by_key(peer_rank);
            lookup.autocrypt = match peers.iter().find_map(|p| p.autocrypt) {
                Some(state) => Some(state),
                None => self
                    .store
                    .autocrypt_peer(actor.id, &address)
                    .await?
                    .as_ref()
                    .map(autocrypt_state),
            };
            for peer in peers {
                lookup.candidates.push(Candidate {
                    kind: peer.kind,
                    source: LookupSource::Peer,
                    fingerprint: peer.fingerprint,
                    public: peer.public,
                    chain: peer.chain,
                    info: peer.info,
                    peer_key: Some(peer.id),
                    verified: peer.verified,
                    fetched_at: None,
                });
            }

            if local.is_some() {
                out.push(lookup);
                continue;
            }

            // 3. Contacts and the GAL.
            for key in contacts.iter().flatten().filter(|k| k.address == address) {
                let kind = match key.media_type.as_str() {
                    MEDIA_PGP_KEYS => KeyKind::OpenPgp,
                    MEDIA_PKIX_CERT => KeyKind::Smime,
                    _ => continue,
                };
                if !kinds.contains(&kind) {
                    continue;
                }
                let Ok(inspected) = inspect(kind, &key.data, now) else {
                    continue;
                };
                if !inspected.info.binds(&address) {
                    continue;
                }
                lookup.candidates.push(Candidate {
                    kind,
                    source: match key.origin {
                        ContactOrigin::Directory => LookupSource::Directory,
                        ContactOrigin::Personal | ContactOrigin::Shared => LookupSource::Contact,
                    },
                    fingerprint: inspected.fingerprint,
                    public: inspected.public,
                    chain: Vec::new(),
                    info: inspected.info,
                    peer_key: None,
                    verified: false,
                    fetched_at: None,
                });
            }

            // 4. WKD.
            if kinds.contains(&KeyKind::OpenPgp) {
                if !policy.allow_external_lookup || !settings.lookup_wkd {
                    lookup.wkd = RemoteStatus::Disabled;
                } else {
                    let (status, found) = self
                        .remote(actor, "wkd", &address, remote, now, |crypto| {
                            Box::pin(crypto.wkd_fetch(address.clone()))
                        })
                        .await?;
                    lookup.wkd = status;
                    lookup.candidates.extend(found);
                }
            }

            // 5. keys.openpgp.org, only when nothing found an OpenPGP key.
            let has_openpgp = lookup.candidates.iter().any(|c| c.kind == KeyKind::OpenPgp);
            if kinds.contains(&KeyKind::OpenPgp) && !has_openpgp {
                if !policy.allow_external_lookup
                    || !policy.allow_keyserver
                    || !settings.lookup_keyserver
                {
                    lookup.vks = RemoteStatus::Disabled;
                } else {
                    let url = format!(
                        "{}/vks/v1/by-email/{}",
                        self.config.keyserver.trim_end_matches('/'),
                        utf8_percent_encode(&address, COMPONENT)
                    );
                    let (status, found) = self
                        .remote(actor, "vks", &address, remote, now, |crypto| {
                            Box::pin(crypto.vks_fetch(url.clone()))
                        })
                        .await?;
                    lookup.vks = status;
                    lookup.candidates.extend(found);
                }
            }
            out.push(lookup);
        }
        Ok(out)
    }

    /// One remote source for one address: the cache, then (when `remote`
    /// and the user's budget allow) a fetch, whose answer is cached.
    async fn remote<F>(
        &self,
        actor: &Account,
        source: &str,
        key: &str,
        remote: bool,
        now: i64,
        fetch: F,
    ) -> Result<(RemoteStatus, Vec<Candidate>)>
    where
        F: FnOnce(&Crypto) -> std::pin::Pin<Box<dyn Future<Output = Remote> + Send + '_>>,
    {
        let lookup_source = if source == "wkd" {
            LookupSource::Wkd
        } else {
            LookupSource::Vks
        };
        let by_fingerprint = !key.contains('@');
        let (address, fingerprint) = if by_fingerprint {
            (None, Some(key))
        } else {
            (Some(key), None)
        };
        let cached = self
            .store
            .lookup_cache(actor.org_id, source, key, now)
            .await?;
        if let Some(cached) = &cached {
            let found = match (&cached.status[..], &cached.data) {
                ("found", Some(data)) => remote_candidates(
                    data,
                    address,
                    fingerprint,
                    lookup_source,
                    cached.fetched_at,
                    now,
                ),
                _ => Vec::new(),
            };
            // A found answer whose keys all expired is fetched again.
            let stale = cached.status == "found"
                && !found
                    .iter()
                    .any(|c| c.info.status(now) == KeyStatus::Active);
            if !stale || !remote {
                return Ok((RemoteStatus::Cached, found));
            }
        }
        if !remote {
            return Ok((RemoteStatus::Skipped, Vec::new()));
        }
        let budget = format!("{}", actor.id);
        if !self.limits.lookups_minute.try_acquire(&budget, 1)
            || !self.limits.lookups_hour.try_acquire(&budget, 1)
        {
            return Ok((RemoteStatus::RateLimited, Vec::new()));
        }
        let answer = fetch(self).await;
        let domain = key.rsplit_once('@').map_or(key, |(_, d)| d);
        let mut failure = RemoteStatus::Error;
        let (status, data, method, ttl) = match answer {
            Remote::Found(data, method) => {
                let found = remote_candidates(&data, address, fingerprint, lookup_source, now, now);
                if found.is_empty() {
                    // An answer without a key for the address is no answer.
                    ("not_found", None, method, NOT_FOUND_TTL)
                } else {
                    ("found", Some(data), method, FOUND_TTL)
                }
            }
            Remote::NotFound => ("not_found", None, None, NOT_FOUND_TTL),
            Remote::Error(status) => {
                tracing::debug!(
                    source,
                    domain,
                    status = status.as_str(),
                    "key lookup failed"
                );
                if status == RemoteStatus::RateLimited {
                    return Ok((status, Vec::new()));
                }
                failure = status;
                ("error", None, None, ERROR_TTL)
            }
        };
        tracing::debug!(source, domain, status, "key lookup");
        self.store
            .put_lookup_cache(
                actor.org_id,
                LookupCacheRecord {
                    source: source.to_owned(),
                    address: key.to_owned(),
                    status: status.to_owned(),
                    data: data.clone(),
                    method,
                    fetched_at: now,
                    expires_at: now + ttl,
                },
            )
            .await?;
        Ok(match (status, data) {
            ("found", Some(data)) => (
                RemoteStatus::Found,
                remote_candidates(&data, address, fingerprint, lookup_source, now, now),
            ),
            ("not_found", _) => (RemoteStatus::NotFound, Vec::new()),
            _ => (failure, Vec::new()),
        })
    }

    /// Advanced, then direct only when `openpgpkey.<domain>` does not exist
    /// (NXDOMAIN or no address records); a timeout or an error is no reason
    /// to fall back (draft §3.1).
    async fn wkd_fetch(&self, address: String) -> Remote {
        let Some((local, domain)) = wkd::split(&address) else {
            return Remote::NotFound;
        };
        let domain = domain.to_ascii_lowercase();
        let hash = wkd::hash(local);
        let local = utf8_percent_encode(local, COMPONENT).to_string();
        let advanced = format!(
            "https://openpgpkey.{domain}/.well-known/openpgpkey/{domain}/hu/{hash}?l={local}"
        );
        match self.get_key(&advanced, "application/octet-stream").await {
            Err(FetchError::NoSuchHost) => {}
            other => return remote_of(other, "advanced"),
        }
        let direct = format!("https://{domain}/.well-known/openpgpkey/hu/{hash}?l={local}");
        remote_of(
            self.get_key(&direct, "application/octet-stream").await,
            "direct",
        )
    }

    async fn vks_fetch(&self, url: String) -> Remote {
        remote_of(self.get_key(&url, "application/pgp-keys").await, "vks")
    }

    async fn get_key(
        &self,
        url: &str,
        accept: &'static str,
    ) -> std::result::Result<crate::fetch::Response, FetchError> {
        self.fetcher
            .fetch(&Request {
                url: url.to_owned(),
                post: None,
                accept,
                max_size: MAX_REMOTE_KEY,
                https_only: true,
                follow_redirects: true,
            })
            .await
    }

    /// Own keys, peer keys, then (if the user enabled it) VKS by
    /// fingerprint.
    pub async fn lookup_fingerprints(
        &self,
        actor: &Account,
        fingerprints: &[String],
    ) -> Result<Vec<Lookup>> {
        if fingerprints.len() > MAX_LOOKUP_FINGERPRINTS {
            return Err(crate::CryptoError::Refused(Refusal::RequestTooLarge));
        }
        let now = unix_now();
        let settings = self.settings(actor).await?;
        let policy = self.policy().await?;
        let own = self.keys(actor).await?;
        let peers = self.peer_keys(actor, None).await?;
        let mut by_fpr: HashMap<String, Vec<Candidate>> = HashMap::new();
        for key in own {
            by_fpr
                .entry(key.fingerprint.clone())
                .or_default()
                .push(Candidate {
                    kind: key.kind,
                    source: LookupSource::Local,
                    fingerprint: key.fingerprint,
                    public: key.public,
                    chain: key.chain,
                    info: key.info,
                    peer_key: None,
                    verified: false,
                    fetched_at: None,
                });
        }
        for key in peers {
            by_fpr
                .entry(key.fingerprint.clone())
                .or_default()
                .push(Candidate {
                    kind: key.kind,
                    source: LookupSource::Peer,
                    fingerprint: key.fingerprint,
                    public: key.public,
                    chain: key.chain,
                    info: key.info,
                    peer_key: Some(key.id),
                    verified: key.verified,
                    fetched_at: None,
                });
        }
        let mut out = Vec::new();
        for fingerprint in fingerprints {
            let fingerprint: String = fingerprint
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>()
                .to_ascii_uppercase();
            let mut lookup = Lookup {
                address: fingerprint.clone(),
                by_fingerprint: true,
                candidates: by_fpr.get(&fingerprint).cloned().unwrap_or_default(),
                wkd: RemoteStatus::Skipped,
                vks: RemoteStatus::Skipped,
                contacts: ContactsStatus::Unavailable,
                autocrypt: None,
            };
            let valid = fingerprint.len() == 40 || fingerprint.len() == 64;
            if lookup.candidates.is_empty() && valid {
                if !policy.allow_external_lookup
                    || !policy.allow_keyserver
                    || !settings.lookup_keyserver
                {
                    lookup.vks = RemoteStatus::Disabled;
                } else {
                    let url = format!(
                        "{}/vks/v1/by-fingerprint/{fingerprint}",
                        self.config.keyserver.trim_end_matches('/')
                    );
                    let (status, found) = self
                        .remote(actor, "vks", &fingerprint, true, now, |crypto| {
                            Box::pin(crypto.vks_fetch(url.clone()))
                        })
                        .await?;
                    lookup.vks = status;
                    lookup.candidates = found;
                }
            }
            out.push(lookup);
        }
        Ok(out)
    }
}

fn remote_of(
    result: std::result::Result<crate::fetch::Response, FetchError>,
    method: &str,
) -> Remote {
    match result {
        Ok(response) if response.status == 200 => {
            Remote::Found(response.body, Some(method.to_owned()))
        }
        Ok(response) if response.status == 404 || response.status == 410 => Remote::NotFound,
        Ok(_) => Remote::Error(RemoteStatus::Error),
        Err(FetchError::NoSuchHost) => Remote::NotFound,
        Err(FetchError::TooLarge) => Remote::Error(RemoteStatus::TooLarge),
        Err(FetchError::RateLimited) => Remote::Error(RemoteStatus::RateLimited),
        Err(_) => Remote::Error(RemoteStatus::Error),
    }
}
