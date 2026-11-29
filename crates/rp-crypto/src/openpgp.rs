//! OpenPGP key inspection (docs/crypto.md 3.2): pure functions over rPGP's
//! packets. rPGP parses packets and verifies signatures; which signatures
//! count, expiry, revocation and key flags (RFC 9580 §5.2.3 and §10) are
//! decided here.
//!
//! A certificate is read as a sequence of components: the primary key with
//! its direct-key and revocation signatures, user IDs and user attributes
//! with theirs, subkeys with theirs. Only self-signatures that verify are
//! kept; third-party certifications are dropped from what we store and
//! serve (they cannot be checked here, and they are how certificate
//! flooding works).

use crate::types::{KeyError, KeyInfo};
use pgp::armor::Dearmor;
use pgp::packet::{
    Packet, PacketParser, PublicKey, PublicSubkey, Signature, SignatureType, UserAttribute, UserId,
};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, KeyVersion, PublicParams, SecretParams, Tag};
use std::io::{BufReader, Read};

/// User IDs per key (docs/crypto.md 2.4).
pub const MAX_USER_IDS: usize = 50;
/// The smallest RSA modulus accepted.
const MIN_RSA_BITS: usize = 2048;

/// Armored or binary transferable public key. Refuses secret packets,
/// more than one primary key, keys without a verified self-signed user ID,
/// RSA under 2048 bits, and keys whose primary-key self-signature does not
/// verify. Returns what it read and the normalised binary key.
pub fn inspect(data: &[u8], now: i64) -> Result<(KeyInfo, Vec<u8>), KeyError> {
    let cert = Cert::parse(data, false)?;
    let info = cert.info(now)?;
    Ok((info, cert.serialize(None)?))
}

/// The certificate cut to what WKD serves for `address`: the primary key,
/// its direct-key and revocation signatures, the user IDs whose address is
/// `address` with their self-signatures, and valid subkeys with their
/// binding signatures. Everything else is dropped.
pub fn for_address(data: &[u8], address: &str) -> Result<Vec<u8>, KeyError> {
    let cert = Cert::parse(data, false)?;
    cert.serialize(Some(&rp_core::normalize_address(address)))
}

/// Every secret key packet of a transferable secret key uses S2K usage
/// 253, 254 or 255 (protected by a passphrase). Returns what the public
/// part says.
pub fn check_protected_secret(data: &[u8]) -> Result<KeyInfo, KeyError> {
    let cert = Cert::parse(data, true)?;
    if cert.secret_usages.is_empty() {
        return Err(KeyError::NotSecret);
    }
    if cert
        .secret_usages
        .iter()
        .any(|usage| !matches!(usage, 253..=255))
    {
        return Err(KeyError::UnprotectedSecret);
    }
    cert.info(crate::unix_now())
}

/// The public part of a transferable secret key, normalised like
/// [`inspect`]'s output, for comparing fingerprints.
pub fn public_of_secret(data: &[u8]) -> Result<Vec<u8>, KeyError> {
    let cert = Cert::parse(data, true)?;
    if cert.secret_usages.is_empty() {
        return Err(KeyError::NotSecret);
    }
    cert.serialize(None)
}

/// The fingerprint of a key, uppercase hex (40 digits for v4, 64 for v6).
pub fn fingerprint(data: &[u8]) -> Result<String, KeyError> {
    Ok(Cert::parse(data, true)?.fingerprint())
}

/// The certificates of a key ring (several transferable public keys one
/// after the other, as a WKD or key server answer may be), each binary.
pub fn split(data: &[u8]) -> Result<Vec<Vec<u8>>, KeyError> {
    let binary = dearmor(data)?;
    let mut certs: Vec<Vec<u8>> = Vec::new();
    for packet in PacketParser::new(BufReader::new(&binary[..])) {
        let packet = packet.map_err(malformed)?;
        if matches!(packet, Packet::PublicKey(_)) {
            certs.push(Vec::new());
        }
        let Some(current) = certs.last_mut() else {
            return Err(malformed("the key ring does not start with a primary key"));
        };
        packet.to_writer(current).map_err(malformed)?;
    }
    Ok(certs)
}

/// ASCII armor of a binary public key, for JMAP's `publicKey`.
pub fn armor(binary: &[u8]) -> String {
    use base64::Engine;
    let body = base64::engine::general_purpose::STANDARD.encode(binary);
    let mut out = String::from("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n");
    for line in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    let crc = crc24(binary);
    let crc = base64::engine::general_purpose::STANDARD.encode(&crc.to_be_bytes()[1..]);
    out.push('=');
    out.push_str(&crc);
    out.push_str("\n-----END PGP PUBLIC KEY BLOCK-----\n");
    out
}

/// RFC 4880 §6.1's CRC-24, which armor checksums still use.
fn crc24(data: &[u8]) -> u32 {
    let mut crc: u32 = 0x00B7_04CE;
    for &byte in data {
        crc ^= u32::from(byte) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x0100_0000 != 0 {
                crc ^= 0x0186_4CFB;
            }
        }
    }
    crc & 0x00FF_FFFF
}

/// The addr-spec in a user ID such as `Name <a@b>` or `a@b`, lowercased.
pub fn user_id_address(user_id: &str) -> Option<String> {
    let inner = match (user_id.rfind('<'), user_id.rfind('>')) {
        (Some(open), Some(close)) if open < close => &user_id[open + 1..close],
        _ => user_id.trim(),
    };
    let inner = inner.trim();
    let (local, domain) = inner.rsplit_once('@')?;
    let plain = |s: &str| !s.is_empty() && !s.chars().any(|c| c.is_whitespace() || c == '<');
    (plain(local) && plain(domain)).then(|| rp_core::normalize_address(inner))
}

fn malformed(error: impl std::fmt::Display) -> KeyError {
    KeyError::Malformed(error.to_string())
}

/// Binary from armored or binary input.
fn dearmor(data: &[u8]) -> Result<Vec<u8>, KeyError> {
    let start = data
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(0);
    if data[start..].starts_with(b"-----BEGIN PGP") {
        let mut binary = Vec::new();
        Dearmor::new(BufReader::new(&data[start..]))
            .read_to_end(&mut binary)
            .map_err(malformed)?;
        Ok(binary)
    } else {
        Ok(data.to_vec())
    }
}

struct User {
    id: UserId,
    text: String,
    sigs: Vec<Signature>,
}

struct Attribute {
    attr: UserAttribute,
    sigs: Vec<Signature>,
}

struct Subkey {
    key: PublicSubkey,
    sigs: Vec<Signature>,
}

/// A certificate as components, before any signature is judged.
struct Cert {
    primary: PublicKey,
    direct: Vec<Signature>,
    users: Vec<User>,
    attributes: Vec<Attribute>,
    subkeys: Vec<Subkey>,
    /// S2K usage octets of the secret packets, when parsing a secret key.
    secret_usages: Vec<u8>,
}

enum Current {
    Primary,
    User,
    Attribute,
    Subkey,
}

fn s2k_usage(params: &SecretParams) -> u8 {
    match params {
        SecretParams::Plain(_) => 0,
        SecretParams::Encrypted(encrypted) => encrypted.string_to_key_id(),
    }
}

fn sig_time(sig: &Signature) -> i64 {
    sig.created().map_or(0, |t| i64::from(t.as_secs()))
}

fn sig_type(sig: &Signature) -> Option<SignatureType> {
    sig.typ()
}

/// Signatures are only judged by what they say; ones dated in the future
/// (beyond a day of clock skew) do not count yet.
fn current(sig: &Signature, now: i64) -> bool {
    sig_time(sig) <= now + 86_400
}

fn sig_expired(sig: &Signature, now: i64) -> bool {
    match sig.signature_expiration_time() {
        Some(d) if d.as_secs() > 0 => sig_time(sig) + i64::from(d.as_secs()) <= now,
        _ => false,
    }
}

impl Cert {
    fn parse(data: &[u8], allow_secret: bool) -> Result<Self, KeyError> {
        let binary = dearmor(data)?;
        let mut primary: Option<PublicKey> = None;
        let mut direct = Vec::new();
        let mut users: Vec<User> = Vec::new();
        let mut attributes: Vec<Attribute> = Vec::new();
        let mut subkeys: Vec<Subkey> = Vec::new();
        let mut secret_usages = Vec::new();
        let mut current = Current::Primary;
        for packet in PacketParser::new(BufReader::new(&binary[..])) {
            let packet = packet.map_err(malformed)?;
            let is_primary = matches!(packet, Packet::PublicKey(_) | Packet::SecretKey(_));
            if is_primary && primary.is_some() {
                return Err(KeyError::SeveralPrimaryKeys);
            }
            if !is_primary && primary.is_none() {
                return Err(malformed("the key does not start with a primary key"));
            }
            match packet {
                Packet::PublicKey(key) => {
                    primary = Some(key);
                    current = Current::Primary;
                }
                Packet::SecretKey(key) => {
                    if !allow_secret {
                        return Err(KeyError::SecretPacketInPublic);
                    }
                    secret_usages.push(s2k_usage(key.secret_params()));
                    primary = Some(key.public_key().clone());
                    current = Current::Primary;
                }
                Packet::PublicSubkey(key) => {
                    subkeys.push(Subkey {
                        key,
                        sigs: Vec::new(),
                    });
                    current = Current::Subkey;
                }
                Packet::SecretSubkey(key) => {
                    if !allow_secret {
                        return Err(KeyError::SecretPacketInPublic);
                    }
                    secret_usages.push(s2k_usage(key.secret_params()));
                    subkeys.push(Subkey {
                        key: key.public_key().clone(),
                        sigs: Vec::new(),
                    });
                    current = Current::Subkey;
                }
                Packet::UserId(id) => {
                    let text = String::from_utf8_lossy(id.id()).into_owned();
                    users.push(User {
                        id,
                        text,
                        sigs: Vec::new(),
                    });
                    current = Current::User;
                }
                Packet::UserAttribute(attr) => {
                    attributes.push(Attribute {
                        attr,
                        sigs: Vec::new(),
                    });
                    current = Current::Attribute;
                }
                Packet::Signature(sig) => {
                    let sigs = match current {
                        Current::Primary => Some(&mut direct),
                        Current::User => users.last_mut().map(|u| &mut u.sigs),
                        Current::Attribute => attributes.last_mut().map(|a| &mut a.sigs),
                        Current::Subkey => subkeys.last_mut().map(|k| &mut k.sigs),
                    };
                    if let Some(sigs) = sigs {
                        sigs.push(sig);
                    }
                }
                Packet::Trust(_) | Packet::Marker(_) | Packet::Padding(_) => {}
                _ => return Err(malformed("not a transferable key")),
            }
        }
        let primary = primary.ok_or_else(|| malformed("no primary key"))?;
        match primary.version() {
            KeyVersion::V4 | KeyVersion::V6 => {}
            other => return Err(KeyError::UnsupportedVersion(u8::from(other))),
        }
        Ok(Cert {
            primary,
            direct,
            users,
            attributes,
            subkeys,
            secret_usages,
        })
    }

    fn fingerprint(&self) -> String {
        format!("{:X}", self.primary.fingerprint())
    }

    fn version(&self) -> u8 {
        u8::from(self.primary.version())
    }

    fn created(&self) -> i64 {
        i64::from(self.primary.created_at().as_secs())
    }

    // --- which signatures count ------------------------------------------

    fn valid_direct(&self) -> Vec<&Signature> {
        self.direct
            .iter()
            .filter(|s| sig_type(s) == Some(SignatureType::Key))
            .filter(|s| s.verify_key(&self.primary).is_ok())
            .collect()
    }

    fn valid_revocations(&self) -> Vec<&Signature> {
        self.direct
            .iter()
            .filter(|s| sig_type(s) == Some(SignatureType::KeyRevocation))
            .filter(|s| s.verify_key(&self.primary).is_ok())
            .collect()
    }

    fn user_certs<'a>(&self, user: &'a User) -> Vec<&'a Signature> {
        user.sigs
            .iter()
            .filter(|s| {
                matches!(
                    sig_type(s),
                    Some(
                        SignatureType::CertGeneric
                            | SignatureType::CertPersona
                            | SignatureType::CertCasual
                            | SignatureType::CertPositive
                    )
                )
            })
            .filter(|s| {
                s.verify_certification(&self.primary, Tag::UserId, &user.id)
                    .is_ok()
            })
            .collect()
    }

    fn user_revocations<'a>(&self, user: &'a User) -> Vec<&'a Signature> {
        user.sigs
            .iter()
            .filter(|s| sig_type(s) == Some(SignatureType::CertRevocation))
            .filter(|s| {
                s.verify_certification(&self.primary, Tag::UserId, &user.id)
                    .is_ok()
            })
            .collect()
    }

    /// A user ID counts with a valid self-signature and no later valid
    /// certification revocation.
    fn user_valid(&self, user: &User, now: i64) -> bool {
        let certs = self.user_certs(user);
        let Some(newest) = certs
            .iter()
            .filter(|s| current(s, now) && !sig_expired(s, now))
            .map(|s| sig_time(s))
            .max()
        else {
            return false;
        };
        !self
            .user_revocations(user)
            .iter()
            .any(|r| current(r, now) && sig_time(r) >= newest)
    }

    fn attribute_sigs<'a>(&self, attr: &'a Attribute) -> Vec<&'a Signature> {
        attr.sigs
            .iter()
            .filter(|s| {
                s.verify_certification(&self.primary, Tag::UserAttribute, &attr.attr)
                    .is_ok()
            })
            .collect()
    }

    fn subkey_bindings<'a>(&self, subkey: &'a Subkey) -> Vec<&'a Signature> {
        subkey
            .sigs
            .iter()
            .filter(|s| sig_type(s) == Some(SignatureType::SubkeyBinding))
            .filter(|s| s.verify_subkey_binding(&self.primary, &subkey.key).is_ok())
            .collect()
    }

    fn subkey_revocations<'a>(&self, subkey: &'a Subkey) -> Vec<&'a Signature> {
        subkey
            .sigs
            .iter()
            .filter(|s| sig_type(s) == Some(SignatureType::SubkeyRevocation))
            .filter(|s| s.verify_subkey_binding(&self.primary, &subkey.key).is_ok())
            .collect()
    }

    // --- facts -------------------------------------------------------------

    fn info(&self, now: i64) -> Result<KeyInfo, KeyError> {
        if rsa_bits(self.primary.public_params(), &self.primary_body()?)
            .is_some_and(|bits| bits < MIN_RSA_BITS)
        {
            return Err(KeyError::WeakKey);
        }
        // Every self-signature on the primary key must verify: a key whose
        // only binding signatures are broken is refused, not trimmed.
        let direct = self.valid_direct();
        let users: Vec<&User> = self
            .users
            .iter()
            .filter(|u| self.user_valid(u, now))
            .collect();
        if users.is_empty() {
            let any_cert = self.users.iter().any(|u| !self.user_certs(u).is_empty());
            return Err(if self.users.is_empty() || any_cert {
                KeyError::NoVerifiedUserId
            } else {
                KeyError::BadSelfSignature
            });
        }
        if users.len() > MAX_USER_IDS {
            return Err(KeyError::TooManyUserIds(MAX_USER_IDS));
        }

        // The newest valid self-signature on the primary: a direct-key
        // signature, or the binding of the primary user ID (the one flagged
        // primary, else any).
        let mut bindings: Vec<&Signature> = users
            .iter()
            .flat_map(|u| self.user_certs(u))
            .filter(|s| current(s, now))
            .collect();
        if bindings.iter().any(|s| s.is_primary()) {
            bindings.retain(|s| s.is_primary());
        }
        // A v6 key's direct-key signature is authoritative (RFC 9580
        // §5.2.3.10); otherwise the newest wins, a direct-key signature on a
        // tie (`max_by_key` keeps the last of equals).
        let direct: Vec<&Signature> = direct.into_iter().filter(|s| current(s, now)).collect();
        let candidates: Vec<&Signature> = if self.version() == 6 && !direct.is_empty() {
            direct
        } else {
            bindings.into_iter().chain(direct).collect()
        };
        let primary_sig = candidates
            .into_iter()
            .max_by_key(|s| sig_time(s))
            .ok_or(KeyError::BadSelfSignature)?;
        let created = self.created();
        let expires_at = primary_sig
            .key_expiration_time()
            .filter(|d| d.as_secs() > 0)
            .map(|d| created + i64::from(d.as_secs()));
        let revoked_at = self
            .valid_revocations()
            .iter()
            .filter(|s| current(s, now))
            .map(|s| sig_time(s))
            .min();
        let primary_flags = primary_sig.key_flags();
        let primary_alive = revoked_at.is_none() && expires_at.is_none_or(|at| at > now);

        let mut can_encrypt = primary_alive
            && (primary_flags.encrypt_comms() || primary_flags.encrypt_storage())
            && can_encrypt_algorithm(self.primary.public_params());
        let mut can_sign = primary_alive && primary_flags.sign();
        let mut encryption_algorithm = None;
        for subkey in &self.subkeys {
            let Some(binding) = self
                .subkey_bindings(subkey)
                .into_iter()
                .filter(|s| current(s, now))
                .max_by_key(|s| sig_time(s))
            else {
                continue;
            };
            if !self
                .subkey_revocations(subkey)
                .iter()
                .all(|r| !current(r, now))
            {
                continue;
            }
            let subkey_created = i64::from(subkey.key.created_at().as_secs());
            let alive = binding
                .key_expiration_time()
                .filter(|d| d.as_secs() > 0)
                .is_none_or(|d| subkey_created + i64::from(d.as_secs()) > now);
            let weak = rsa_bits(subkey.key.public_params(), &packet_body(&subkey.key)?)
                .is_some_and(|bits| bits < MIN_RSA_BITS);
            if !alive || !primary_alive || weak {
                continue;
            }
            let flags = binding.key_flags();
            if (flags.encrypt_comms() || flags.encrypt_storage())
                && can_encrypt_algorithm(subkey.key.public_params())
            {
                can_encrypt = true;
                encryption_algorithm.get_or_insert_with(|| {
                    algorithm_name(subkey.key.public_params(), &packet_body(&subkey.key).ok())
                });
            }
            // A signing subkey needs its back-signature (RFC 9580 §5.2.1).
            if flags.sign()
                && binding.embedded_signature().is_some_and(|back| {
                    back.verify_primary_key_binding(&subkey.key, &self.primary)
                        .is_ok()
                })
            {
                can_sign = true;
            }
        }

        let primary_name = algorithm_name(self.primary.public_params(), &self.primary_body().ok());
        let algorithm = match encryption_algorithm {
            Some(sub) if sub != primary_name => format!("{primary_name}+{sub}"),
            _ => primary_name,
        };
        let user_ids: Vec<String> = users.iter().map(|u| u.text.clone()).collect();
        let mut emails: Vec<String> = Vec::new();
        for address in user_ids.iter().filter_map(|u| user_id_address(u)) {
            if !emails.contains(&address) {
                emails.push(address);
            }
        }
        Ok(KeyInfo {
            algorithm,
            user_ids,
            emails,
            created_at: created,
            expires_at,
            revoked_at,
            can_encrypt,
            can_sign,
            version: self.version(),
        })
    }

    fn primary_body(&self) -> Result<Vec<u8>, KeyError> {
        packet_body(&self.primary)
    }

    /// The binary certificate with only verifying self-signatures; with
    /// `address`, only the user IDs of that address.
    fn serialize(&self, address: Option<&str>) -> Result<Vec<u8>, KeyError> {
        let mut out = Vec::new();
        let mut write = |packet: Packet| packet.to_writer(&mut out).map_err(malformed);
        write(Packet::PublicKey(self.primary.clone()))?;
        for sig in self
            .valid_revocations()
            .into_iter()
            .chain(self.valid_direct())
        {
            write(Packet::Signature(sig.clone()))?;
        }
        let mut users = 0;
        for user in &self.users {
            let certs = self.user_certs(user);
            if certs.is_empty() {
                continue;
            }
            if let Some(address) = address
                && user_id_address(&user.text).as_deref() != Some(address)
            {
                continue;
            }
            users += 1;
            write(Packet::UserId(user.id.clone()))?;
            for sig in certs.into_iter().chain(self.user_revocations(user)) {
                write(Packet::Signature(sig.clone()))?;
            }
        }
        if address.is_some() && users == 0 {
            return Err(KeyError::NoUserIdForAddress);
        }
        if address.is_none() {
            for attr in &self.attributes {
                let sigs = self.attribute_sigs(attr);
                if sigs.is_empty() {
                    continue;
                }
                write(Packet::UserAttribute(attr.attr.clone()))?;
                for sig in sigs {
                    write(Packet::Signature(sig.clone()))?;
                }
            }
        }
        for subkey in &self.subkeys {
            let bindings = self.subkey_bindings(subkey);
            if bindings.is_empty() {
                continue;
            }
            write(Packet::PublicSubkey(subkey.key.clone()))?;
            for sig in self.subkey_revocations(subkey).into_iter().chain(bindings) {
                write(Packet::Signature(sig.clone()))?;
            }
        }
        Ok(out)
    }
}

/// A key packet's body (version, creation time, algorithm, parameters).
fn packet_body(key: &impl Serialize) -> Result<Vec<u8>, KeyError> {
    let mut body = Vec::new();
    key.to_writer(&mut body).map_err(malformed)?;
    Ok(body)
}

/// The modulus size of an RSA key, from the first MPI of its packet body.
fn rsa_bits(params: &PublicParams, body: &[u8]) -> Option<usize> {
    if !matches!(params, PublicParams::RSA(_)) {
        return None;
    }
    // v4: version, 4 octets of time, algorithm, then n as an MPI. v6 adds
    // a 4-octet length of the key material after the algorithm.
    let at = match body.first() {
        Some(6) => 10,
        _ => 6,
    };
    let bits = body.get(at..at + 2)?;
    Some(usize::from(u16::from_be_bytes([bits[0], bits[1]])))
}

fn can_encrypt_algorithm(params: &PublicParams) -> bool {
    matches!(
        params,
        PublicParams::RSA(_)
            | PublicParams::ECDH(_)
            | PublicParams::Elgamal(_)
            | PublicParams::X25519(_)
            | PublicParams::X448(_)
    )
}

fn algorithm_name(params: &PublicParams, body: &Option<Vec<u8>>) -> String {
    use pgp::types::{EcdhPublicParams, EcdsaPublicParams};
    match params {
        PublicParams::RSA(_) => match body.as_deref().and_then(|b| rsa_bits(params, b)) {
            Some(bits) => format!("rsa{}", round_bits(bits)),
            None => "rsa".into(),
        },
        PublicParams::DSA(_) => "dsa".into(),
        PublicParams::Elgamal(_) => "elgamal".into(),
        PublicParams::EdDSALegacy(_) | PublicParams::Ed25519(_) => "ed25519".into(),
        PublicParams::Ed448(_) => "ed448".into(),
        PublicParams::X25519(_) => "x25519".into(),
        PublicParams::X448(_) => "x448".into(),
        PublicParams::ECDH(ecdh) => match ecdh {
            EcdhPublicParams::Curve25519Legacy { .. } => "cv25519".into(),
            EcdhPublicParams::P256 { .. } => "ecdh-p256".into(),
            EcdhPublicParams::P384 { .. } => "ecdh-p384".into(),
            EcdhPublicParams::P521 { .. } => "ecdh-p521".into(),
            _ => "ecdh".into(),
        },
        PublicParams::ECDSA(ecdsa) => match ecdsa {
            EcdsaPublicParams::P256 { .. } => "ecdsa-p256".into(),
            EcdsaPublicParams::P384 { .. } => "ecdsa-p384".into(),
            EcdsaPublicParams::P521 { .. } => "ecdsa-p521".into(),
            _ => "ecdsa".into(),
        },
        _ => "unknown".into(),
    }
}

/// MPIs drop leading zero bits; name the size the key was made with.
fn round_bits(bits: usize) -> usize {
    bits.div_ceil(8) * 8
}

#[cfg(test)]
mod tests;
