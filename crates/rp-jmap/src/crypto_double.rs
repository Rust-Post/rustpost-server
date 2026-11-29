//! An in-memory [`CryptoApi`] with the rules of docs/crypto.md section 3,
//! for testing the JMAP surface without the crypto domain.
//!
//! Its "keys" are text, so tests can write them by hand:
//!
//! ```text
//! fpr: 8F3A…          (required)
//! uid: Ana <ana@example.org>
//! expires: 1900000000
//! revoked: 1800000000
//! encrypt: no
//! secret              (a secret packet in a public key)
//! ```
//!
//! Armor around it is removed first. An escrow is accepted unless it
//! contains `unprotected`; one that contains `fpr: X` must name the key's
//! fingerprint.

use crate::crypto_api::*;
use async_trait::async_trait;
use rp_core::{AccountId, normalize_address};
use rp_mail::Account;
use std::collections::HashMap;
use std::sync::Mutex;

pub(crate) struct Double {
    pub state: Mutex<State>,
}

pub(crate) struct State {
    next: i64,
    keys: HashMap<AccountId, Vec<(OwnKey, Option<SecretBundle>)>>,
    /// Logins of the accounts the double has seen, for local lookups.
    accounts: HashMap<AccountId, String>,
    peers: HashMap<AccountId, Vec<PeerKey>>,
    settings: HashMap<AccountId, Settings>,
    pub policy: Policy,
    pub roots: Vec<TrustRoot>,
    pub wkd_domains: Vec<String>,
    /// Remote keys by address, served as WKD answers.
    pub remote: HashMap<String, Vec<u8>>,
    /// The last lookup call: addresses, kinds and `remote`.
    pub last_lookup: Option<(Vec<String>, Vec<KeyKind>, bool)>,
}

impl Double {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State {
                next: 100,
                keys: HashMap::new(),
                accounts: HashMap::new(),
                peers: HashMap::new(),
                settings: HashMap::new(),
                policy: Policy {
                    allow_escrow: true,
                    allow_external_lookup: true,
                    allow_keyserver: true,
                    revision: 3,
                    updated_at: 0,
                },
                roots: Vec::new(),
                wkd_domains: vec!["example.org".into()],
                remote: HashMap::new(),
                last_lookup: None,
            }),
        }
    }
}

const NOW: i64 = 1_800_000_000;

fn default_settings() -> Settings {
    Settings {
        default_kind: KeyKind::OpenPgp,
        sign_by_default: false,
        encrypt_by_default: false,
        autocrypt_send: true,
        autocrypt_collect: true,
        lookup_wkd: true,
        lookup_keyserver: false,
        unlock_minutes: 15,
        smime_hide_subject: false,
        modseq: 0,
    }
}

fn text_of(data: &[u8]) -> String {
    let text = String::from_utf8_lossy(data).into_owned();
    if !text.trim_start().starts_with("-----BEGIN ") {
        return text;
    }
    // Armor: the base64 between the blank line and the END line.
    let body: String = text
        .lines()
        .skip_while(|l| !l.is_empty())
        .take_while(|l| !l.starts_with("-----END"))
        .collect();
    crate::crypto_key::decode_base64(&body)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default()
}

/// The double's inspection: (fingerprint, info, normalised bytes).
fn inspect(data: &[u8]) -> Result<(String, KeyInfo, Vec<u8>)> {
    let text = text_of(data);
    let mut fingerprint = None;
    let mut info = KeyInfo {
        algorithm: "ed25519+cv25519".into(),
        user_ids: Vec::new(),
        emails: Vec::new(),
        created_at: 1_700_000_000,
        expires_at: None,
        revoked_at: None,
        can_encrypt: true,
        can_sign: true,
        version: 4,
    };
    for line in text.lines() {
        let (key, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.trim();
        match key.trim() {
            "fpr" => fingerprint = Some(value.to_ascii_uppercase()),
            "uid" => {
                info.user_ids.push(value.to_owned());
                if let Some(start) = value.find('<') {
                    let email = value[start + 1..].trim_end_matches('>');
                    info.emails.push(normalize_address(email));
                }
            }
            "expires" => info.expires_at = value.parse().ok(),
            "revoked" => info.revoked_at = value.parse().ok(),
            "encrypt" => info.can_encrypt = value != "no",
            "secret" => return Err(CryptoError::Refused(Refusal::SecretPacketInPublic)),
            _ => {}
        }
    }
    let fingerprint =
        fingerprint.ok_or_else(|| CryptoError::Invalid(KeyError::Malformed("no fpr".into())))?;
    if info.user_ids.is_empty() {
        return Err(CryptoError::Invalid(KeyError::NoVerifiedUserId));
    }
    Ok((fingerprint, info, text.into_bytes()))
}

impl State {
    fn id(&mut self) -> i64 {
        self.next += 1;
        self.next
    }

    fn own(&mut self, actor: &Account) -> &mut Vec<(OwnKey, Option<SecretBundle>)> {
        self.accounts.insert(actor.id, actor.login.clone());
        self.keys.entry(actor.id).or_default()
    }
}

fn check_secret(secret: &SecretBundle, fingerprint: &str, allowed: bool) -> Result<()> {
    if !allowed {
        return Err(CryptoError::Refused(Refusal::EscrowDisabled));
    }
    let text = String::from_utf8_lossy(&secret.data);
    if text.contains("unprotected") {
        return Err(CryptoError::Refused(Refusal::UnprotectedSecret));
    }
    if let Some(line) = text.lines().find_map(|l| l.strip_prefix("fpr:"))
        && line.trim().to_ascii_uppercase() != fingerprint
    {
        return Err(CryptoError::Refused(Refusal::FingerprintMismatch));
    }
    Ok(())
}

fn make_default(keys: &mut [(OwnKey, Option<SecretBundle>)], kind: KeyKind, id: KeyId) {
    for (key, _) in keys.iter_mut().filter(|(k, _)| k.kind == kind) {
        key.is_default = key.id == id;
    }
}

#[async_trait]
impl CryptoApi for Double {
    async fn state(&self, _actor: &Account, _kind: &str) -> Result<rp_core::Seq> {
        Ok(self.state.lock().unwrap().next)
    }

    async fn wkd_domains(&self, actor: &Account) -> Result<Vec<String>> {
        let state = self.state.lock().unwrap();
        let own = rp_core::domain_of(&actor.login).map(normalize_address);
        Ok(state
            .wkd_domains
            .iter()
            .filter(|d| own.as_deref() == Some(d.as_str()))
            .cloned()
            .collect())
    }

    async fn keys(&self, actor: &Account) -> Result<Vec<OwnKey>> {
        let mut state = self.state.lock().unwrap();
        Ok(state.own(actor).iter().map(|(k, _)| k.clone()).collect())
    }

    async fn add_key(&self, actor: &Account, new: NewKey) -> Result<OwnKey> {
        if new.public.len() > 256 * 1024 {
            return Err(CryptoError::Refused(Refusal::TooLarge));
        }
        let (fingerprint, info, public) = inspect(&new.public)?;
        let login = normalize_address(&actor.login);
        let addresses: Vec<String> = info
            .emails
            .iter()
            .filter(|e| **e == login)
            .cloned()
            .collect();
        if addresses.is_empty() {
            return Err(CryptoError::Refused(Refusal::NoOwnAddress));
        }
        if !info.can_encrypt {
            return Err(CryptoError::Refused(Refusal::CannotEncrypt));
        }
        let mut state = self.state.lock().unwrap();
        let allowed = state.policy.allow_escrow;
        if let Some(secret) = &new.secret {
            check_secret(secret, &fingerprint, allowed)?;
        }
        let id = state.id();
        let keys = state.own(actor);
        if let Some((existing, _)) = keys
            .iter()
            .find(|(k, _)| k.kind == new.kind && k.fingerprint == fingerprint)
        {
            return Err(CryptoError::Refused(Refusal::AlreadyExists {
                existing: existing.id,
            }));
        }
        if keys.len() >= 20 {
            return Err(CryptoError::Refused(Refusal::TooManyKeys));
        }
        let first = !keys.iter().any(|(k, _)| k.kind == new.kind);
        let key = OwnKey {
            id,
            kind: new.kind,
            fingerprint,
            public,
            chain: new.chain,
            has_secret: new.secret.is_some(),
            info,
            addresses,
            is_default: false,
            publish: new.publish,
            label: new.label,
            added_at: NOW,
            updated_at: NOW,
            modseq: id,
        };
        keys.push((key, new.secret));
        if first || new.is_default {
            make_default(keys, new.kind, id);
        }
        Ok(keys.iter().find(|(k, _)| k.id == id).unwrap().0.clone())
    }

    async fn update_key(&self, actor: &Account, id: KeyId, change: KeyChange) -> Result<OwnKey> {
        let mut state = self.state.lock().unwrap();
        state.next += 1;
        let allowed = state.policy.allow_escrow;
        let keys = state.own(actor);
        let index = keys
            .iter()
            .position(|(k, _)| k.id == id)
            .ok_or(CryptoError::NotFound)?;
        let kind = keys[index].0.kind;
        let fingerprint = keys[index].0.fingerprint.clone();
        if let Some(public) = &change.public {
            let (other, info, bytes) = inspect(public)?;
            if other != fingerprint {
                return Err(CryptoError::Refused(Refusal::FingerprintMismatch));
            }
            keys[index].0.info = info;
            keys[index].0.public = bytes;
        }
        if let Some(secret) = change.secret {
            if let Some(secret) = &secret {
                check_secret(secret, &fingerprint, allowed)?;
            }
            keys[index].0.has_secret = secret.is_some();
            keys[index].1 = secret;
        }
        if let Some(publish) = change.publish {
            keys[index].0.publish = publish;
        }
        if let Some(label) = change.label {
            keys[index].0.label = label;
        }
        if change.is_default == Some(true) {
            make_default(keys, kind, id);
        }
        Ok(keys[index].0.clone())
    }

    async fn remove_key(&self, actor: &Account, id: KeyId) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        state.next += 1;
        let keys = state.own(actor);
        let index = keys
            .iter()
            .position(|(k, _)| k.id == id)
            .ok_or(CryptoError::NotFound)?;
        let (gone, _) = keys.remove(index);
        if gone.is_default
            && let Some(next) = keys
                .iter()
                .filter(|(k, _)| k.kind == gone.kind && k.info.status(NOW) == KeyStatus::Active)
                .map(|(k, _)| (k.added_at, k.id))
                .max()
        {
            make_default(keys, gone.kind, next.1);
        }
        Ok(())
    }

    async fn secret(&self, actor: &Account, id: KeyId) -> Result<Option<SecretBundle>> {
        let mut state = self.state.lock().unwrap();
        let keys = state.own(actor);
        let (_, secret) = keys
            .iter()
            .find(|(k, _)| k.id == id)
            .ok_or(CryptoError::NotFound)?;
        Ok(secret.clone())
    }

    async fn peer_keys(&self, actor: &Account, address: Option<&str>) -> Result<Vec<PeerKey>> {
        let state = self.state.lock().unwrap();
        Ok(state
            .peers
            .get(&actor.id)
            .into_iter()
            .flatten()
            .filter(|k| address.is_none_or(|a| k.address == a))
            .cloned()
            .collect())
    }

    async fn add_peer_key(
        &self,
        actor: &Account,
        kind: KeyKind,
        address: &str,
        public: Vec<u8>,
        chain: Vec<Vec<u8>>,
        source: PeerSource,
        verified: bool,
    ) -> Result<PeerKey> {
        if public.len() > 64 * 1024 {
            return Err(CryptoError::Refused(Refusal::TooLarge));
        }
        let (fingerprint, info, public) = inspect(&public)?;
        if !info.emails.iter().any(|e| e == address) {
            return Err(CryptoError::Refused(Refusal::NoUserIdForEmail));
        }
        let mut state = self.state.lock().unwrap();
        let id = state.id();
        let peers = state.peers.entry(actor.id).or_default();
        if let Some(existing) = peers
            .iter_mut()
            .find(|k| k.kind == kind && k.address == address && k.fingerprint == fingerprint)
        {
            existing.public = public;
            existing.info = info;
            existing.verified |= verified;
            existing.last_seen_at = NOW + 1;
            if source == PeerSource::Import {
                existing.source = source;
            }
            return Ok(existing.clone());
        }
        if peers.len() >= 5000 {
            return Err(CryptoError::Refused(Refusal::TooManyPeerKeys));
        }
        let key = PeerKey {
            id,
            kind,
            address: address.to_owned(),
            fingerprint,
            public,
            chain,
            source,
            verified,
            info,
            autocrypt: None,
            first_seen_at: NOW,
            last_seen_at: NOW + id,
            modseq: id,
        };
        peers.push(key.clone());
        Ok(key)
    }

    async fn set_peer_verified(
        &self,
        actor: &Account,
        id: PeerKeyId,
        verified: bool,
    ) -> Result<PeerKey> {
        let mut state = self.state.lock().unwrap();
        state.next += 1;
        let key = state
            .peers
            .get_mut(&actor.id)
            .and_then(|peers| peers.iter_mut().find(|k| k.id == id))
            .ok_or(CryptoError::NotFound)?;
        key.verified = verified;
        Ok(key.clone())
    }

    async fn remove_peer_key(&self, actor: &Account, id: PeerKeyId) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        state.next += 1;
        let peers = state.peers.entry(actor.id).or_default();
        let before = peers.len();
        peers.retain(|k| k.id != id);
        if peers.len() == before {
            return Err(CryptoError::NotFound);
        }
        Ok(())
    }

    async fn lookup(
        &self,
        actor: &Account,
        addresses: &[String],
        kinds: &[KeyKind],
        remote: bool,
    ) -> Result<Vec<Lookup>> {
        let mut state = self.state.lock().unwrap();
        state.last_lookup = Some((addresses.to_vec(), kinds.to_vec(), remote));
        let external = state.policy.allow_external_lookup;
        let mut out = Vec::new();
        // Answered in reverse, to prove the JMAP layer keeps the order.
        for address in addresses.iter().rev() {
            let mut candidates = Vec::new();
            let local = state
                .accounts
                .iter()
                .find(|(_, login)| normalize_address(login) == *address)
                .map(|(id, _)| *id);
            for (key, _) in local
                .and_then(|id| state.keys.get(&id))
                .into_iter()
                .flatten()
            {
                if key.publish && kinds.contains(&key.kind) {
                    candidates.push(Candidate {
                        kind: key.kind,
                        source: LookupSource::Local,
                        fingerprint: key.fingerprint.clone(),
                        public: key.public.clone(),
                        chain: key.chain.clone(),
                        info: key.info.clone(),
                        peer_key: None,
                        verified: false,
                        fetched_at: None,
                    });
                }
            }
            for key in state.peers.get(&actor.id).into_iter().flatten() {
                if key.address == *address && kinds.contains(&key.kind) {
                    candidates.push(Candidate {
                        kind: key.kind,
                        source: LookupSource::Peer,
                        fingerprint: key.fingerprint.clone(),
                        public: key.public.clone(),
                        chain: key.chain.clone(),
                        info: key.info.clone(),
                        peer_key: Some(key.id),
                        verified: key.verified,
                        fetched_at: None,
                    });
                }
            }
            let wkd = if local.is_some() || !remote {
                RemoteStatus::Skipped
            } else if !external {
                RemoteStatus::Disabled
            } else if let Some(data) = state.remote.get(address) {
                let (fingerprint, info, public) = inspect(data)?;
                candidates.push(Candidate {
                    kind: KeyKind::OpenPgp,
                    source: LookupSource::Wkd,
                    fingerprint,
                    public,
                    chain: Vec::new(),
                    info,
                    peer_key: None,
                    verified: false,
                    fetched_at: Some(NOW),
                });
                RemoteStatus::Found
            } else {
                RemoteStatus::NotFound
            };
            out.push(Lookup {
                address: address.clone(),
                by_fingerprint: false,
                candidates,
                wkd,
                vks: RemoteStatus::Skipped,
                contacts: ContactsStatus::Unavailable,
                autocrypt: None,
            });
        }
        Ok(out)
    }

    async fn lookup_fingerprints(
        &self,
        actor: &Account,
        fingerprints: &[String],
    ) -> Result<Vec<Lookup>> {
        let state = self.state.lock().unwrap();
        Ok(fingerprints
            .iter()
            .map(|fingerprint| {
                let candidates = state
                    .peers
                    .get(&actor.id)
                    .into_iter()
                    .flatten()
                    .filter(|k| k.fingerprint == *fingerprint)
                    .map(|key| Candidate {
                        kind: key.kind,
                        source: LookupSource::Peer,
                        fingerprint: key.fingerprint.clone(),
                        public: key.public.clone(),
                        chain: key.chain.clone(),
                        info: key.info.clone(),
                        peer_key: Some(key.id),
                        verified: key.verified,
                        fetched_at: None,
                    })
                    .collect();
                Lookup {
                    address: fingerprint.clone(),
                    by_fingerprint: true,
                    candidates,
                    wkd: RemoteStatus::Skipped,
                    vks: RemoteStatus::Disabled,
                    contacts: ContactsStatus::Unavailable,
                    autocrypt: None,
                }
            })
            .collect())
    }

    async fn wkd_enabled(&self, domain: &str) -> Result<bool> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .wkd_domains
            .iter()
            .any(|d| d == domain))
    }

    async fn settings(&self, actor: &Account) -> Result<Settings> {
        let state = self.state.lock().unwrap();
        Ok(state
            .settings
            .get(&actor.id)
            .cloned()
            .unwrap_or_else(default_settings))
    }

    async fn set_settings(&self, actor: &Account, change: SettingsChange) -> Result<Settings> {
        let mut state = self.state.lock().unwrap();
        if change.lookup_keyserver == Some(true) && !state.policy.allow_keyserver {
            return Err(CryptoError::Refused(Refusal::KeyserverDisabled));
        }
        state.next += 1;
        let settings = state
            .settings
            .entry(actor.id)
            .or_insert_with(default_settings);
        macro_rules! apply {
            ($($field:ident),*) => { $( if let Some(v) = change.$field { settings.$field = v; } )* };
        }
        apply!(
            default_kind,
            sign_by_default,
            encrypt_by_default,
            autocrypt_send,
            autocrypt_collect,
            lookup_wkd,
            lookup_keyserver,
            unlock_minutes,
            smime_hide_subject
        );
        Ok(settings.clone())
    }

    async fn policy(&self) -> Result<Policy> {
        Ok(self.state.lock().unwrap().policy.clone())
    }

    async fn trust_roots(&self) -> Result<Vec<TrustRoot>> {
        Ok(self.state.lock().unwrap().roots.clone())
    }

    async fn pki_fetch(
        &self,
        _actor: &Account,
        requests: Vec<PkiRequest>,
    ) -> Result<Vec<PkiResponse>> {
        Ok(requests
            .into_iter()
            .map(|request| {
                if request.url.contains("127.0.0.1") {
                    PkiResponse {
                        status: RemoteStatus::Forbidden,
                        content_type: None,
                        data: None,
                    }
                } else {
                    let content_type = match request.kind {
                        PkiKind::Ocsp => "application/ocsp-response",
                        PkiKind::Crl => "application/pkix-crl",
                        PkiKind::CaIssuers => "application/pkix-cert",
                    };
                    PkiResponse {
                        status: RemoteStatus::Found,
                        content_type: Some(content_type.into()),
                        data: Some(request.body.unwrap_or_else(|| request.url.into_bytes())),
                    }
                }
            })
            .collect())
    }
}
