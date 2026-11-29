//! Validation against a signed tree served on loopback.

use crate::dnssec::{Found, LookupError, Mode, Resolver, Settings, Status};
use crate::testzone::{Running, Signing, TestDns};
use hickory_resolver::proto::rr::{RData, RecordType};
use std::time::Duration;

const TLSA: &str = "3 1 1 0000000000000000000000000000000000000000000000000000000000000000";

async fn tree() -> Running {
    let mut dns = TestDns::new();
    dns.zone("test", Signing::Signed)
        .zone("secure.test", Signing::Signed)
        .zone("plain.test", Signing::Unsigned)
        .zone("broken.test", Signing::WrongKey)
        .record("secure.test", RecordType::MX, "10 mx.secure.test.")
        .record("mx.secure.test", RecordType::A, "127.0.0.1")
        .record("_25._tcp.mx.secure.test", RecordType::TLSA, TLSA)
        .record("_25._tcp.bad.secure.test", RecordType::TLSA, TLSA)
        .record("alias.secure.test", RecordType::CNAME, "mx.secure.test.")
        .record("nodata.secure.test", RecordType::TXT, "x")
        .record("plain.test", RecordType::MX, "10 mx.plain.test.")
        .record("mx.plain.test", RecordType::A, "127.0.0.1")
        .record("broken.test", RecordType::MX, "10 mx.broken.test.")
        .corrupt("_25._tcp.bad.secure.test", RecordType::TLSA);
    dns.start().await
}

fn resolver(running: &Running, mode: Mode, anchor: bool) -> Resolver {
    Resolver::new(&Settings {
        nameservers: vec![running.addr],
        mode,
        trust_anchor: anchor.then(|| running.trust_anchor.clone()),
        cache: false,
        timeout: Some(Duration::from_secs(2)),
        attempts: Some(1),
    })
    .unwrap()
}

async fn status(
    resolver: &Resolver,
    name: &str,
    kind: RecordType,
) -> Result<(String, Status), LookupError> {
    let answer = resolver.lookup(name, kind).await?;
    let found = match &answer.found {
        Found::Records(records) => records
            .iter()
            .map(|r| r.record_type().to_string())
            .collect::<Vec<_>>()
            .join(","),
        Found::NoData => "nodata".into(),
        Found::NxDomain => "nxdomain".into(),
    };
    Ok((found, answer.status))
}

#[tokio::test]
async fn secure_insecure_and_bogus_are_told_apart() {
    let running = tree().await;
    let resolver = resolver(&running, Mode::Validate, true);
    assert_eq!(resolver.validation().await, Ok(true));
    let secure = |found: &str| Ok((found.to_owned(), Status::Secure));
    let insecure = |found: &str| Ok((found.to_owned(), Status::Insecure));

    assert_eq!(
        status(&resolver, "secure.test", RecordType::MX).await,
        secure("MX")
    );
    assert_eq!(
        status(&resolver, "_25._tcp.mx.secure.test", RecordType::TLSA).await,
        secure("TLSA")
    );
    // Denials proven with NSEC: no such type, no such name.
    assert_eq!(
        status(&resolver, "nodata.secure.test", RecordType::TLSA).await,
        secure("nodata")
    );
    assert_eq!(
        status(&resolver, "_25._tcp.nothing.secure.test", RecordType::TLSA).await,
        secure("nxdomain")
    );
    // A CNAME chain inside signed data stays secure, also when its
    // target has no records of the type.
    assert_eq!(
        status(&resolver, "alias.secure.test", RecordType::A).await,
        secure("CNAME,A")
    );
    assert_eq!(
        status(&resolver, "alias.secure.test", RecordType::AAAA).await,
        secure("nodata")
    );

    // Below an unsigned delegation (no DS, proven by the parent's NSEC).
    assert_eq!(
        status(&resolver, "plain.test", RecordType::MX).await,
        insecure("MX")
    );
    assert_eq!(
        status(&resolver, "_25._tcp.mx.plain.test", RecordType::TLSA).await,
        insecure("nxdomain")
    );

    // Keys that do not match the parent's DS, and a broken signature.
    let bogus = status(&resolver, "broken.test", RecordType::MX).await;
    assert!(
        bogus.as_ref().is_err_and(LookupError::is_bogus),
        "{bogus:?}"
    );
    let bogus = status(&resolver, "_25._tcp.bad.secure.test", RecordType::TLSA).await;
    assert!(
        bogus.as_ref().is_err_and(LookupError::is_bogus),
        "{bogus:?}"
    );
}

#[tokio::test]
async fn the_records_come_back_with_their_data() {
    let running = tree().await;
    let resolver = resolver(&running, Mode::Validate, true);
    let answer = resolver
        .lookup("_25._tcp.mx.secure.test.", RecordType::TLSA)
        .await
        .unwrap();
    let records = crate::tlsa_records(answer.records());
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].to_string(), TLSA);
    let answer = resolver
        .lookup("secure.test", RecordType::MX)
        .await
        .unwrap();
    assert!(matches!(&answer.records()[0].data, RData::MX(mx) if mx.preference == 10));
}

#[tokio::test]
async fn auto_mode_falls_back_when_the_resolver_cannot_validate() {
    let running = tree().await;
    // The tree is signed by a root that is not the real one: to a
    // validator with the real root keys nothing here validates, as with a
    // resolver that strips signatures.
    let auto = resolver(&running, Mode::Auto, false);
    assert!(auto.validation().await.is_err());
    assert_eq!(
        status(&auto, "secure.test", RecordType::MX).await,
        Ok(("MX".into(), Status::Insecure))
    );
    // Validate insists, and everything fails.
    let strict = resolver(&running, Mode::Validate, false);
    let bogus = status(&strict, "secure.test", RecordType::MX).await;
    assert!(bogus.is_err(), "{bogus:?}");
    // Off never validates.
    let off = resolver(&running, Mode::Off, true);
    assert_eq!(off.validation().await, Ok(false));
    assert_eq!(
        status(&off, "broken.test", RecordType::MX).await,
        Ok(("MX".into(), Status::Insecure))
    );
    // Auto with the right anchor validates.
    let auto = resolver(&running, Mode::Auto, true);
    assert_eq!(auto.validation().await, Ok(true));
    assert_eq!(
        status(&auto, "secure.test", RecordType::MX).await,
        Ok(("MX".into(), Status::Secure))
    );
}

/// Against the real root through the system resolver; needs the network,
/// so it only runs when asked: `cargo test -p rp-dane -- --ignored`.
#[tokio::test]
#[ignore = "needs the network"]
async fn real_dns() {
    let resolver = Resolver::new(&Settings {
        mode: Mode::Validate,
        timeout: Some(Duration::from_secs(5)),
        ..Settings::default()
    })
    .unwrap();
    assert_eq!(resolver.validation().await, Ok(true));
    for (name, kind) in [
        ("example.com", RecordType::A),
        ("ietf.org", RecordType::MX),
        ("google.com", RecordType::A),
        ("nonexistent.example.com", RecordType::A),
        ("rustpost.org", RecordType::MX),
        ("mail.rustpost.org", RecordType::A),
        ("mail.rustpost.org", RecordType::AAAA),
        ("_25._tcp.mail.rustpost.org", RecordType::TLSA),
        ("dnssec-failed.org", RecordType::A),
    ] {
        println!("{name} {kind}: {:?}", status(&resolver, name, kind).await);
    }
    // Domains known to publish DANE: their MX hosts' TLSA records.
    for domain in ["posteo.de", "mailbox.org", "freebsd.org"] {
        let Ok(mx) = resolver.lookup(domain, RecordType::MX).await else {
            println!("{domain} MX: failed");
            continue;
        };
        for record in mx.records() {
            if let RData::MX(mx_record) = &record.data {
                let host = mx_record.exchange.to_ascii();
                let tlsa = resolver
                    .lookup(&format!("_25._tcp.{host}"), RecordType::TLSA)
                    .await
                    .map(|a| (crate::tlsa_records(a.records()).len(), a.status));
                println!("{domain} MX {host} ({:?}): TLSA {tlsa:?}", mx.status);
            }
        }
    }
    let secure = status(&resolver, "example.com", RecordType::A).await;
    assert!(matches!(secure, Ok((_, Status::Secure))), "{secure:?}");
    let insecure = status(&resolver, "google.com", RecordType::A).await;
    assert!(
        matches!(insecure, Ok((_, Status::Insecure))),
        "{insecure:?}"
    );
    // Bogus here, or SERVFAIL from a resolver that validates itself.
    let bogus = status(&resolver, "dnssec-failed.org", RecordType::A).await;
    assert!(bogus.is_err(), "{bogus:?}");
}
