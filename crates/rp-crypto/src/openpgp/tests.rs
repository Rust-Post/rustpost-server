//! Inspection of fixture keys made by GnuPG 2.5 and OpenPGP.js 6.3
//! (interop/fixtures/crypto/README.md says how each was made).

use super::*;
use crate::KeyStatus;

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("../../../../interop/fixtures/crypto/", $name)).as_slice()
    };
}

const ED25519: &[u8] = fixture!("gpg-ed25519.asc");
const ED25519_BINARY: &[u8] = fixture!("gpg-ed25519.pgp");
const ED25519_SECRET: &[u8] = fixture!("gpg-ed25519-secret.asc");
const RSA3072: &[u8] = fixture!("gpg-rsa3072.asc");
const RSA1024: &[u8] = fixture!("gpg-rsa1024.asc");
const EXPIRED: &[u8] = fixture!("gpg-expired.asc");
const REVOKED: &[u8] = fixture!("gpg-revoked.asc");
const SUBKEY_REVOKED: &[u8] = fixture!("gpg-subkey-revoked.asc");
const UNPROTECTED: &[u8] = fixture!("gpg-unprotected-secret.asc");
const JS_V4: &[u8] = fixture!("openpgpjs-v4.asc");
const JS_V4_SECRET: &[u8] = fixture!("openpgpjs-v4-secret.asc");
const JS_V6: &[u8] = fixture!("openpgpjs-v6.asc");

/// 2026-11-28, after every fixture was made.
const NOW: i64 = 1_795_824_000;
const CREATED: i64 = 1_793_491_200;

fn packets(data: &[u8]) -> Vec<Packet> {
    let binary = dearmor(data).unwrap();
    PacketParser::new(BufReader::new(&binary[..]))
        .map(|p| p.unwrap())
        .collect()
}

fn tags(data: &[u8]) -> Vec<u8> {
    packets(data)
        .iter()
        .map(|p| match p {
            Packet::PublicKey(_) => 6,
            Packet::PublicSubkey(_) => 14,
            Packet::UserId(_) => 13,
            Packet::Signature(_) => 2,
            Packet::UserAttribute(_) => 17,
            _ => 0,
        })
        .collect()
}

fn serialize(packets: &[Packet]) -> Vec<u8> {
    let mut out = Vec::new();
    for packet in packets {
        packet.to_writer(&mut out).unwrap();
    }
    out
}

#[test]
fn gnupg_ed25519_key() {
    let (info, normalised) = inspect(ED25519, NOW).unwrap();
    assert_eq!(info.algorithm, "ed25519+cv25519");
    assert_eq!(info.version, 4);
    assert_eq!(
        info.user_ids,
        [
            "Ana García <ana@example.test>",
            "Ana García <ana@other.test>"
        ]
    );
    assert_eq!(info.emails, ["ana@example.test", "ana@other.test"]);
    assert_eq!(info.created_at, CREATED);
    let expires = info.expires_at.expect("gpg set three years");
    assert!(expires > CREATED + 3 * 364 * 86_400 && expires < CREATED + 3 * 367 * 86_400);
    assert!(info.can_encrypt && info.can_sign);
    assert_eq!(info.status(NOW), KeyStatus::Active);
    assert_eq!(info.status(expires), KeyStatus::Expired);
    assert!(info.binds("ANA@example.test"));

    // Binary input reads the same, and the normalised key reads back alike.
    assert_eq!(inspect(ED25519_BINARY, NOW).unwrap().0, info);
    let (again, renormalised) = inspect(&normalised, NOW).unwrap();
    assert_eq!(again, info);
    assert_eq!(renormalised, normalised);
    assert_eq!(fingerprint(ED25519).unwrap().len(), 40);
    assert_eq!(
        fingerprint(ED25519).unwrap(),
        fingerprint(&normalised).unwrap()
    );
    // Our armor reads back too.
    assert_eq!(inspect(armor(&normalised).as_bytes(), NOW).unwrap().0, info);
}

#[test]
fn rsa_keys_and_the_minimum_size() {
    let (info, _) = inspect(RSA3072, NOW).unwrap();
    assert_eq!(info.algorithm, "rsa3072");
    assert_eq!(info.expires_at, None);
    assert!(info.can_encrypt && info.can_sign);
    assert_eq!(info.emails, ["bo@remote.test"]);
    assert_eq!(inspect(RSA1024, NOW).unwrap_err(), KeyError::WeakKey);
}

#[test]
fn expired_revoked_and_subkey_revoked() {
    let (expired, _) = inspect(EXPIRED, NOW).unwrap();
    assert_eq!(expired.status(NOW), KeyStatus::Expired);
    assert!(!expired.can_encrypt && !expired.can_sign);
    assert!(expired.expires_at.unwrap() < NOW);

    let (revoked, _) = inspect(REVOKED, NOW).unwrap();
    assert_eq!(revoked.status(NOW), KeyStatus::Revoked);
    assert!(revoked.revoked_at.is_some());
    assert!(!revoked.can_encrypt);

    let (subkey, normalised) = inspect(SUBKEY_REVOKED, NOW).unwrap();
    assert_eq!(subkey.status(NOW), KeyStatus::Active);
    assert!(!subkey.can_encrypt, "its only encryption subkey is revoked");
    assert!(subkey.can_sign);
    // The subkey and its revocation travel on, so clients learn of it.
    assert_eq!(tags(&normalised), [6, 13, 2, 14, 2, 2]);
}

#[test]
fn openpgp_js_keys() {
    let (v4, _) = inspect(JS_V4, NOW).unwrap();
    assert_eq!(v4.algorithm, "ed25519+cv25519");
    assert_eq!(v4.emails, ["ana@example.test", "sales@example.test"]);
    let (v6, _) = inspect(JS_V6, NOW).unwrap();
    assert_eq!(v6.version, 6);
    assert_eq!(v6.algorithm, "ed25519+x25519");
    assert_eq!(fingerprint(JS_V6).unwrap().len(), 64);
    assert!(v6.can_encrypt && v6.can_sign);
}

#[test]
fn a_user_id_with_a_broken_self_signature_does_not_count() {
    // Ana's key with Bo's user ID certification on her second user ID: it
    // does not verify against her primary key.
    let mut ana = packets(ED25519);
    let bo = packets(RSA3072);
    let bo_cert = bo
        .iter()
        .find(|p| matches!(p, Packet::Signature(s) if s.is_certification()))
        .unwrap()
        .clone();
    let second_uid_sig = ana
        .iter()
        .enumerate()
        .filter(|(_, p)| matches!(p, Packet::Signature(s) if s.is_certification()))
        .nth(1)
        .unwrap()
        .0;
    ana[second_uid_sig] = bo_cert.clone();
    let (info, normalised) = inspect(&serialize(&ana), NOW).unwrap();
    assert_eq!(info.emails, ["ana@example.test"]);
    assert_eq!(tags(&normalised), [6, 13, 2, 14, 2]);

    // With both user IDs broken, the key is refused.
    let first_uid_sig = ana
        .iter()
        .position(|p| matches!(p, Packet::Signature(s) if s.is_certification()))
        .unwrap();
    ana[first_uid_sig] = bo_cert;
    assert_eq!(
        inspect(&serialize(&ana), NOW).unwrap_err(),
        KeyError::BadSelfSignature
    );
}

#[test]
fn secret_packets_and_several_primary_keys_are_refused() {
    assert_eq!(
        inspect(ED25519_SECRET, NOW).unwrap_err(),
        KeyError::SecretPacketInPublic
    );
    let mut two = dearmor(ED25519).unwrap();
    two.extend(dearmor(RSA3072).unwrap());
    assert_eq!(
        inspect(&two, NOW).unwrap_err(),
        KeyError::SeveralPrimaryKeys
    );
    assert!(matches!(
        inspect(b"not a key", NOW),
        Err(KeyError::Malformed(_))
    ));
    assert!(matches!(inspect(b"", NOW), Err(KeyError::Malformed(_))));
}

#[test]
fn secret_keys_must_be_protected() {
    let gnupg = check_protected_secret(ED25519_SECRET).unwrap();
    assert_eq!(gnupg.emails, ["ana@example.test", "ana@other.test"]);
    // OpenPGP.js with AEAD and Argon2 (S2K usage 253).
    assert!(check_protected_secret(JS_V4_SECRET).is_ok());
    assert_eq!(
        check_protected_secret(UNPROTECTED).unwrap_err(),
        KeyError::UnprotectedSecret
    );
    assert_eq!(
        check_protected_secret(ED25519).unwrap_err(),
        KeyError::NotSecret
    );
    let public = public_of_secret(ED25519_SECRET).unwrap();
    assert_eq!(fingerprint(&public).unwrap(), fingerprint(ED25519).unwrap());
    assert_eq!(
        inspect(&public, NOW).unwrap().1,
        inspect(ED25519, NOW).unwrap().1
    );
    assert_eq!(public_of_secret(ED25519).unwrap_err(), KeyError::NotSecret);
}

#[test]
fn for_address_keeps_only_that_user_id() {
    let cut = for_address(ED25519, "ANA@other.test").unwrap();
    let (info, _) = inspect(&cut, NOW).unwrap();
    assert_eq!(info.user_ids, ["Ana García <ana@other.test>"]);
    assert!(info.can_encrypt);
    assert_eq!(tags(&cut), [6, 13, 2, 14, 2]);
    assert_eq!(fingerprint(&cut).unwrap(), fingerprint(ED25519).unwrap());
    assert_eq!(
        for_address(ED25519, "eva@example.test").unwrap_err(),
        KeyError::NoUserIdForAddress
    );
}

#[test]
fn addresses_in_user_ids() {
    for (user_id, address) in [
        ("Ana <Ana@Example.org>", Some("ana@example.org")),
        ("ana@example.org", Some("ana@example.org")),
        ("  Ana García  <ana@example.org> ", Some("ana@example.org")),
        ("\"Ek, Bo\" <bo@remote.test>", Some("bo@remote.test")),
        ("Ana", None),
        ("Ana <>", None),
        ("Ana <ana at example.org>", None),
    ] {
        assert_eq!(user_id_address(user_id).as_deref(), address, "{user_id}");
    }
}
