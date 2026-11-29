//! A signed DNS tree on loopback, for tests: one server that plays a
//! recursive resolver for a root, its children and their children, each
//! zone signed (ECDSA P-256, NSEC), unsigned or signed wrong. Validation
//! runs against its root key through [`Running::trust_anchor`].
//!
//! It answers like a recursive resolver: final answers only, CNAMEs
//! followed, DS from the parent side of a zone cut, every NSEC of the zone
//! in a negative answer (the zones are small). No wildcards.

use hickory_resolver::proto::dnssec::crypto::EcdsaSigningKey;
use hickory_resolver::proto::dnssec::rdata::{DNSKEY, DNSSECRData, DS, NSEC, RRSIG};
use hickory_resolver::proto::dnssec::{Algorithm, DigestType, DnssecSigner, PublicKey, SigningKey};
use hickory_resolver::proto::op::{Edns, Message, MessageType, OpCode, ResponseCode};
use hickory_resolver::proto::rr::{DNSClass, Name, RData, Record, RecordSet, RecordType};
use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

/// How a zone is signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signing {
    Signed,
    /// No DNSSEC at all; the parent proves it has no DS.
    Unsigned,
    /// Signed, but with a key the parent's DS does not describe: bogus.
    WrongKey,
}

const TTL: u32 = 300;

fn name(text: &str) -> Name {
    let text = if text.ends_with('.') {
        text.to_owned()
    } else {
        format!("{text}.")
    };
    Name::from_ascii(&text)
        .unwrap_or_else(|e| panic!("bad name {text}: {e}"))
        .to_lowercase()
}

struct ZoneSpec {
    apex: Name,
    signing: Signing,
    records: Vec<(Name, RecordType, RData)>,
}

/// The tree to serve. The root zone exists from the start, signed.
pub struct TestDns {
    zones: Vec<ZoneSpec>,
    corrupt: HashSet<(Name, RecordType)>,
}

impl Default for TestDns {
    fn default() -> Self {
        Self::new()
    }
}

/// An RRset and its signatures.
#[derive(Clone, Default)]
struct Set {
    records: Vec<Record>,
    rrsigs: Vec<Record>,
}

struct Zone {
    apex: Name,
    signed: bool,
    sets: BTreeMap<(Name, RecordType), Set>,
}

/// The server, for as long as the test runs.
pub struct Running {
    pub addr: SocketAddr,
    /// The root's key as a DNSKEY line, for [`crate::Settings::trust_anchor`].
    pub trust_anchor: String,
}

struct Key {
    signer: DnssecSigner,
    dnskey: DNSKEY,
}

fn key(apex: &Name) -> Key {
    let algorithm = Algorithm::ECDSAP256SHA256;
    let pkcs8 = EcdsaSigningKey::generate_pkcs8(algorithm).expect("key generation");
    let signing = EcdsaSigningKey::from_pkcs8(&pkcs8, algorithm).expect("key");
    let public = signing.to_public_key().expect("public key");
    let dnskey = DNSKEY::from_key(&public);
    let signer = DnssecSigner::new(
        dnskey.clone(),
        Box::new(signing),
        apex.clone(),
        Duration::from_secs(3 * 86_400),
    );
    Key { signer, dnskey }
}

fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(TABLE[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn sign(set: &mut Set, owner: &Name, kind: RecordType, key: &Key, corrupt: bool) {
    let mut rrset = RecordSet::with_ttl(owner.clone(), kind, TTL);
    rrset.set_records(set.records.clone());
    let inception = time::OffsetDateTime::now_utc() - time::Duration::hours(1);
    let rrsig = RRSIG::from_rrset(&rrset, DNSClass::IN, inception, &key.signer).expect("signing");
    let rrsig = if corrupt {
        let mut sig = rrsig.sig().to_vec();
        if let Some(last) = sig.last_mut() {
            *last ^= 0xff;
        }
        RRSIG::from_sig(rrsig.input().clone(), sig)
    } else {
        rrsig
    };
    set.rrsigs = vec![Record::from_rdata(
        owner.clone(),
        TTL,
        RData::DNSSEC(DNSSECRData::RRSIG(rrsig)),
    )];
}

impl TestDns {
    pub fn new() -> Self {
        Self {
            zones: vec![ZoneSpec {
                apex: Name::root(),
                signing: Signing::Signed,
                records: Vec::new(),
            }],
            corrupt: HashSet::new(),
        }
    }

    /// Adds a zone below one already added.
    pub fn zone(&mut self, apex: &str, signing: Signing) -> &mut Self {
        self.zones.push(ZoneSpec {
            apex: name(apex),
            signing,
            records: Vec::new(),
        });
        self
    }

    /// Adds a record, its data in zone-file syntax (`10 mx.example.test.`),
    /// to the deepest zone that holds the name.
    pub fn record(&mut self, owner: &str, kind: RecordType, data: &str) -> &mut Self {
        let owner = name(owner);
        let rdata = RData::try_from_str(kind, data)
            .unwrap_or_else(|e| panic!("bad {kind} data {data:?}: {e}"));
        let zone = self
            .zones
            .iter_mut()
            .filter(|z| z.apex.zone_of(&owner))
            .max_by_key(|z| z.apex.num_labels())
            .expect("the root holds every name");
        zone.records.push((owner, kind, rdata));
        self
    }

    /// Breaks the signature of one RRset, which makes it bogus.
    pub fn corrupt(&mut self, owner: &str, kind: RecordType) -> &mut Self {
        self.corrupt.insert((name(owner), kind));
        self
    }

    fn parent_of(&self, apex: &Name) -> Option<usize> {
        self.zones
            .iter()
            .enumerate()
            .filter(|(_, z)| z.apex != *apex && z.apex.zone_of(apex))
            .max_by_key(|(_, z)| z.apex.num_labels())
            .map(|(at, _)| at)
    }

    fn build(&self) -> (Vec<Zone>, String) {
        // The key in the zone, and the one its parent's DS describes.
        let keys: Vec<Option<(Key, Option<Key>)>> = self
            .zones
            .iter()
            .map(|z| match z.signing {
                Signing::Unsigned => None,
                Signing::Signed => Some((key(&z.apex), None)),
                Signing::WrongKey => Some((key(&z.apex), Some(key(&z.apex)))),
            })
            .collect();
        let mut zones: Vec<Zone> = self
            .zones
            .iter()
            .map(|spec| Zone {
                apex: spec.apex.clone(),
                signed: spec.signing != Signing::Unsigned,
                sets: BTreeMap::new(),
            })
            .collect();
        let add = |zone: &mut Zone, owner: &Name, kind: RecordType, rdata: RData| {
            zone.sets
                .entry((owner.clone(), kind))
                .or_default()
                .records
                .push(Record::from_rdata(owner.clone(), TTL, rdata));
        };
        let soa = |apex: &Name| {
            let apex = apex.to_ascii();
            let apex = if apex == "." { String::new() } else { apex };
            format!("ns.{apex} hostmaster.{apex} 1 3600 600 86400 {TTL}")
        };
        for (at, spec) in self.zones.iter().enumerate() {
            let apex = spec.apex.clone();
            let zone = &mut zones[at];
            let ns = name(&format!("ns.{}", apex.to_ascii().trim_start_matches('.')));
            add(
                zone,
                &apex,
                RecordType::SOA,
                RData::try_from_str(RecordType::SOA, &soa(&apex)).expect("SOA"),
            );
            add(
                zone,
                &apex,
                RecordType::NS,
                RData::NS(hickory_resolver::proto::rr::rdata::NS(ns.clone())),
            );
            if let Some((key, _)) = &keys[at] {
                add(
                    zone,
                    &apex,
                    RecordType::DNSKEY,
                    RData::DNSSEC(DNSSECRData::DNSKEY(key.dnskey.clone())),
                );
            }
            for (owner, kind, rdata) in &spec.records {
                add(zone, owner, *kind, rdata.clone());
            }
            if let Some(parent) = self.parent_of(&apex) {
                let parent = &mut zones[parent];
                add(
                    parent,
                    &apex,
                    RecordType::NS,
                    RData::NS(hickory_resolver::proto::rr::rdata::NS(ns)),
                );
                if let Some((key, published)) = &keys[at] {
                    let described = published.as_ref().unwrap_or(key);
                    let public = described.dnskey.public_key();
                    let ds = DS::from_key(public as &dyn PublicKey, &apex, DigestType::SHA256)
                        .expect("DS");
                    add(
                        parent,
                        &apex,
                        RecordType::DS,
                        RData::DNSSEC(DNSSECRData::DS(ds)),
                    );
                }
            }
        }
        // NSEC chains and signatures.
        for (at, zone) in zones.iter_mut().enumerate() {
            let Some((key, _)) = &keys[at] else { continue };
            let cuts: HashSet<Name> = self
                .zones
                .iter()
                .filter(|z| z.apex != zone.apex && zone.apex.zone_of(&z.apex))
                .map(|z| z.apex.clone())
                .collect();
            let mut owners: Vec<Name> = zone.sets.keys().map(|(n, _)| n.clone()).collect();
            owners.sort();
            owners.dedup();
            for (i, owner) in owners.iter().enumerate() {
                let next = owners.get(i + 1).unwrap_or(&zone.apex).clone();
                let types: Vec<RecordType> = zone
                    .sets
                    .keys()
                    .filter(|(n, _)| n == owner)
                    .map(|(_, t)| *t)
                    .collect();
                let nsec = NSEC::new_cover_self(next, types);
                zone.sets.insert(
                    (owner.clone(), RecordType::NSEC),
                    Set {
                        records: vec![Record::from_rdata(
                            owner.clone(),
                            TTL,
                            RData::DNSSEC(DNSSECRData::NSEC(nsec)),
                        )],
                        rrsigs: Vec::new(),
                    },
                );
            }
            for ((owner, kind), set) in zone.sets.iter_mut() {
                // Delegation NS records belong to the child; the parent
                // does not sign them.
                if *kind == RecordType::NS && cuts.contains(owner) {
                    continue;
                }
                let corrupt = self.corrupt.contains(&(owner.clone(), *kind));
                sign(set, owner, *kind, key, corrupt);
            }
        }
        let root = keys[0].as_ref().expect("the root is signed");
        let anchor = format!(
            ". {TTL} IN DNSKEY {} 3 {} {}",
            root.0.dnskey.flags(),
            u8::from(root.0.dnskey.public_key().algorithm()),
            base64(root.0.dnskey.public_key().public_bytes())
        );
        (zones, anchor)
    }

    /// Serves the tree on 127.0.0.1, over UDP and TCP on one port.
    pub async fn start(&self) -> Running {
        let (zones, trust_anchor) = self.build();
        let zones = Arc::new(zones);
        let udp = UdpSocket::bind("127.0.0.1:0").await.expect("udp");
        let addr = udp.local_addr().expect("addr");
        let tcp = TcpListener::bind(addr).await.expect("tcp on the same port");
        let served = zones.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((len, peer)) = udp.recv_from(&mut buf).await else {
                    return;
                };
                if let Some(reply) = respond(&served, &buf[..len], true) {
                    let _ = udp.send_to(&reply, peer).await;
                }
            }
        });
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = tcp.accept().await else {
                    return;
                };
                let zones = zones.clone();
                tokio::spawn(async move {
                    loop {
                        let mut len = [0u8; 2];
                        if stream.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut query = vec![0u8; usize::from(u16::from_be_bytes(len))];
                        if stream.read_exact(&mut query).await.is_err() {
                            return;
                        }
                        let Some(reply) = respond(&zones, &query, false) else {
                            return;
                        };
                        let mut framed = u16::try_from(reply.len())
                            .unwrap_or(0)
                            .to_be_bytes()
                            .to_vec();
                        framed.extend_from_slice(&reply);
                        if stream.write_all(&framed).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        Running { addr, trust_anchor }
    }
}

/// The zone that answers for `owner` and `kind`: the deepest that holds
/// the name, except that DS comes from the parent side of a cut.
fn zone_for<'a>(zones: &'a [Zone], owner: &Name, kind: RecordType) -> &'a Zone {
    zones
        .iter()
        .filter(|z| z.apex.zone_of(owner))
        .filter(|z| !(kind == RecordType::DS && z.apex == *owner && !z.apex.is_root()))
        .max_by_key(|z| z.apex.num_labels())
        .expect("the root holds every name")
}

/// Whether `owner` exists in the zone, as a name with records or as an
/// empty non-terminal above some.
fn exists_in(zone: &Zone, owner: &Name) -> bool {
    zone.sets
        .keys()
        .any(|(n, _)| n == owner || owner.zone_of(n))
}

/// The owner of the NSEC record whose span covers `owner`.
fn covering(zone: &Zone, owner: &Name) -> Option<Name> {
    let mut owners: Vec<&Name> = zone
        .sets
        .keys()
        .filter(|(_, t)| *t == RecordType::NSEC)
        .map(|(n, _)| n)
        .collect();
    owners.sort();
    owners
        .iter()
        .rev()
        .find(|n| **n < owner)
        .or(owners.last())
        .map(|n| (*n).clone())
}

/// The NSEC owners that prove the negative answer about `owner` (RFC
/// 4035, section 3.1.3): the name's own NSEC for NODATA (the covering one
/// at an empty non-terminal); for NXDOMAIN, the one covering the name and
/// the one covering the wildcard at its closest encloser.
fn denial(zone: &Zone, owner: &Name, exists: bool) -> Vec<Name> {
    if exists {
        let own = zone.sets.contains_key(&(owner.clone(), RecordType::NSEC));
        return if own {
            vec![owner.clone()]
        } else {
            covering(zone, owner).into_iter().collect()
        };
    }
    let mut encloser = owner.base_name();
    while !exists_in(zone, &encloser) && !encloser.is_root() {
        encloser = encloser.base_name();
    }
    let wildcard = Name::from_ascii("*")
        .expect("label")
        .append_domain(&encloser)
        .expect("name");
    let mut proofs: Vec<Name> = [covering(zone, owner), covering(zone, &wildcard)]
        .into_iter()
        .flatten()
        .collect();
    proofs.dedup();
    proofs
}

fn push(into: &mut Vec<Record>, set: &Set) {
    into.extend(set.records.iter().cloned());
    into.extend(set.rrsigs.iter().cloned());
}

fn respond(zones: &[Zone], query: &[u8], udp: bool) -> Option<Vec<u8>> {
    let request = Message::from_vec(query).ok()?;
    let question = request.queries.first()?.clone();
    let mut response = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.add_query(question.clone());
    let mut edns = Edns::new();
    edns.set_max_payload(4096);
    edns.flags_mut().dnssec_ok = request.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
    response.set_edns(edns);

    let kind = question.query_type;
    let mut owner = question.name.to_lowercase();
    for _ in 0..8 {
        let zone = zone_for(zones, &owner, kind);
        if let Some(set) = zone.sets.get(&(owner.clone(), kind)) {
            push(&mut response.answers, set);
            break;
        }
        if kind != RecordType::CNAME
            && let Some(set) = zone.sets.get(&(owner.clone(), RecordType::CNAME))
        {
            push(&mut response.answers, set);
            let RData::CNAME(target) = &set.records[0].data else {
                break;
            };
            owner = target.0.to_lowercase();
            continue;
        }
        let exists = exists_in(zone, &owner);
        if !exists {
            response.metadata.response_code = ResponseCode::NXDomain;
        }
        if let Some(soa) = zone.sets.get(&(zone.apex.clone(), RecordType::SOA)) {
            push(&mut response.authorities, soa);
        }
        if zone.signed {
            for proof in denial(zone, &owner, exists) {
                if let Some(set) = zone.sets.get(&(proof, RecordType::NSEC)) {
                    push(&mut response.authorities, set);
                }
            }
        }
        break;
    }
    let bytes = response.to_vec().ok()?;
    if udp && bytes.len() > 1232 {
        let mut truncated = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
        truncated.metadata.truncation = true;
        truncated.metadata.recursion_available = true;
        truncated.add_query(question);
        return truncated.to_vec().ok();
    }
    Some(bytes)
}
