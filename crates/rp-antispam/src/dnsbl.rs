//! DNS blocklists (RFC 5782): is the client address, or a domain, listed
//! in a zone? Names, how answers are read, and a small cache.

use crate::policy::CodeRule;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The name to query for `ip` in `zone`: the address reversed, octet by
/// octet for IPv4 and nibble by nibble for IPv6, in front of the zone. An
/// IPv4 client seen through an IPv6 socket is looked up as IPv4.
pub fn query_name(ip: IpAddr, zone: &str) -> String {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let zone = zone.trim_matches('.');
            let [a, b, c, d] = ip.octets();
            format!("{d}.{c}.{b}.{a}.{zone}")
        }
        IpAddr::V6(ip) => query_name_v6(ip, zone),
    }
}

/// The nibble form for any IPv6 address, also an IPv4-mapped one: the
/// IPv6 test entry of RFC 5782 is `::FFFF:7F00:2`.
pub fn query_name_v6(ip: Ipv6Addr, zone: &str) -> String {
    let zone = zone.trim_matches('.');
    let mut name = String::with_capacity(64 + zone.len());
    for byte in ip.octets().iter().rev() {
        name.push_str(&format!("{:x}.{:x}.", byte & 0x0f, byte >> 4));
    }
    name.push_str(zone);
    name
}

/// The name to query for `domain` in `zone` (RFC 5782, section 3).
pub fn domain_query_name(domain: &str, zone: &str) -> String {
    format!(
        "{}.{}",
        domain.trim_matches('.').to_ascii_lowercase(),
        zone.trim_matches('.')
    )
}

/// How a blocklist says "your query is not welcome": an answer in
/// 127.255.255.0/24. Spamhaus documents `.252` (mistyped zone), `.254`
/// (query through a public resolver) and `.255` (too many queries).
pub fn refusal(answers: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    answers.iter().copied().find(|answer| {
        let [a, b, c, _] = answer.octets();
        a == 127 && b == 255 && c == 255
    })
}

/// Whether the answer to a blocklist query means "listed". Lists answer
/// inside 127.0.0.0/8. Anything else is not theirs (a wildcard or parked
/// zone), and 127.255.255.0/24 is how the large lists say "your resolver
/// may not ask": treating that as a listing would refuse all mail.
pub fn is_listed(answers: &[Ipv4Addr]) -> bool {
    refusal(answers).is_none() && answers.iter().any(|answer| answer.octets()[0] == 127)
}

/// What a blocklist's answer amounts to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    Listed {
        answers: Vec<Ipv4Addr>,
        /// The meanings of the return-code rules that matched, without
        /// repeats or blanks.
        meanings: Vec<String>,
    },
    NotListed,
    /// The list answered, but no return-code rule covers the answer.
    Ignored {
        answers: Vec<Ipv4Addr>,
    },
    /// The list refuses this resolver; never a listing.
    Refused(Ipv4Addr),
    /// No answer in time.
    Timeout,
}

/// Reads `answers` by the blocklist's return-code rules. Without rules
/// every answer in 127.0.0.0/8 is a listing.
pub fn judge(answers: &[Ipv4Addr], codes: &[CodeRule]) -> Reply {
    if let Some(error) = refusal(answers) {
        return Reply::Refused(error);
    }
    let answers: Vec<Ipv4Addr> = answers
        .iter()
        .copied()
        .filter(|answer| answer.octets()[0] == 127)
        .collect();
    if answers.is_empty() {
        return Reply::NotListed;
    }
    if codes.is_empty() {
        return Reply::Listed {
            answers,
            meanings: Vec::new(),
        };
    }
    let mut meanings: Vec<String> = Vec::new();
    let mut matched = false;
    for rule in codes {
        if answers.iter().any(|answer| rule.covers(*answer)) {
            matched = true;
            if !rule.meaning.is_empty() && !meanings.contains(&rule.meaning) {
                meanings.push(rule.meaning.clone());
            }
        }
    }
    if matched {
        Reply::Listed { answers, meanings }
    } else {
        Reply::Ignored { answers }
    }
}

/// An answer is reused for the TTL of its records, within these bounds.
pub const MIN_TTL: Duration = Duration::from_secs(30);
pub const MAX_TTL: Duration = Duration::from_secs(300);
/// "Not listed" carries no TTL we can see.
pub const NEGATIVE_TTL: Duration = Duration::from_secs(60);
const MAX_CACHED: usize = 20_000;

/// Recent answers by query name, so a busy server asks each list about
/// each client once in a while and not once per connection.
#[derive(Default)]
pub struct Cache {
    entries: Mutex<HashMap<String, (Vec<Ipv4Addr>, Instant)>>,
}

impl Cache {
    pub fn get(&self, name: &str, now: Instant) -> Option<Vec<Ipv4Addr>> {
        let entries = self.entries.lock().ok()?;
        entries
            .get(name)
            .filter(|(_, expires)| *expires > now)
            .map(|(answers, _)| answers.clone())
    }

    /// Stores an answer. `expires` is when its records' TTL runs out, if
    /// that is known.
    pub fn put(&self, name: &str, answers: &[Ipv4Addr], expires: Option<Instant>, now: Instant) {
        let lifetime = if answers.is_empty() {
            NEGATIVE_TTL
        } else {
            expires
                .map(|at| at.saturating_duration_since(now))
                .unwrap_or(NEGATIVE_TTL)
                .clamp(MIN_TTL, MAX_TTL)
        };
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        if entries.len() >= MAX_CACHED {
            entries.retain(|_, (_, expires)| *expires > now);
            if entries.len() >= MAX_CACHED {
                entries.clear();
            }
        }
        entries.insert(name.to_owned(), (answers.to_vec(), now + lifetime));
    }
}

/// Whether `zone` can be used as a blocklist zone: a plain host name.
pub fn valid_zone(zone: &str) -> bool {
    !zone.is_empty()
        && zone.len() <= 190
        && zone.contains('.')
        && zone.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(ip: &str, zone: &str) -> String {
        query_name(ip.parse().unwrap(), zone)
    }

    #[test]
    fn ipv4_octets_are_reversed() {
        assert_eq!(name("192.0.2.99", "bl.example"), "99.2.0.192.bl.example");
        assert_eq!(
            name("127.0.0.2", "zen.example.org."),
            "2.0.0.127.zen.example.org"
        );
    }

    #[test]
    fn ipv6_nibbles_are_reversed() {
        // The example of RFC 5782, section 2.4.
        assert_eq!(
            name("2001:db8:1:2:3:4:567:89ab", "ugly.example.com"),
            "b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2.ugly.example.com"
        );
        assert_eq!(
            name("::1", "bl.example"),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.bl.example"
        );
    }

    #[test]
    fn the_ipv6_test_entry_keeps_its_nibbles() {
        assert_eq!(
            query_name_v6("::ffff:7f00:2".parse().unwrap(), "bl.example"),
            "2.0.0.0.0.0.f.7.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.bl.example"
        );
    }

    #[test]
    fn mapped_ipv4_is_looked_up_as_ipv4() {
        assert_eq!(
            name("::ffff:192.0.2.99", "bl.example"),
            "99.2.0.192.bl.example"
        );
    }

    #[test]
    fn only_answers_in_127_8_are_listings() {
        let ip = |text: &str| text.parse::<Ipv4Addr>().unwrap();
        assert!(is_listed(&[ip("127.0.0.2")]));
        assert!(is_listed(&[ip("203.0.113.5"), ip("127.0.1.4")]));
        assert!(!is_listed(&[]));
        assert!(!is_listed(&[ip("203.0.113.5")]));
        // "Query refused" answers of the large public lists.
        assert!(!is_listed(&[ip("127.255.255.254")]));
        assert!(!is_listed(&[ip("127.255.255.252"), ip("127.255.255.255")]));
    }

    #[test]
    fn domains_go_in_front_of_the_zone() {
        assert_eq!(
            domain_query_name("Sender.Example.", "dbl.example.org."),
            "sender.example.dbl.example.org"
        );
    }

    #[test]
    fn answers_are_read_by_the_return_code_rules() {
        let ip = |text: &str| text.parse::<Ipv4Addr>().unwrap();
        let rule = |first: &str, last: &str, meaning: &str| CodeRule {
            first: ip(first),
            last: ip(last),
            meaning: meaning.into(),
        };
        let codes = [
            rule("127.0.0.2", "127.0.0.3", "SBL"),
            rule("127.0.0.4", "127.0.0.7", "XBL"),
            rule("127.0.0.9", "127.0.0.9", ""),
        ];
        assert_eq!(judge(&[], &codes), Reply::NotListed);
        assert_eq!(judge(&[ip("203.0.113.5")], &[]), Reply::NotListed);
        assert_eq!(
            judge(&[ip("127.0.0.2")], &[]),
            Reply::Listed {
                answers: vec![ip("127.0.0.2")],
                meanings: vec![]
            }
        );
        assert_eq!(
            judge(&[ip("127.0.0.3"), ip("127.0.0.5"), ip("127.0.0.2")], &codes),
            Reply::Listed {
                answers: vec![ip("127.0.0.3"), ip("127.0.0.5"), ip("127.0.0.2")],
                meanings: vec!["SBL".into(), "XBL".into()]
            }
        );
        assert_eq!(
            judge(&[ip("127.0.0.9")], &codes),
            Reply::Listed {
                answers: vec![ip("127.0.0.9")],
                meanings: vec![]
            }
        );
        // PBL is not in these rules: the answer does not count.
        assert_eq!(
            judge(&[ip("127.0.0.10")], &codes),
            Reply::Ignored {
                answers: vec![ip("127.0.0.10")]
            }
        );
        // A refusal is never a listing, with or without rules, even next
        // to an answer that would be one.
        for codes in [&codes[..], &[]] {
            assert_eq!(
                judge(&[ip("127.255.255.254")], codes),
                Reply::Refused(ip("127.255.255.254"))
            );
            assert_eq!(
                judge(&[ip("127.0.0.2"), ip("127.255.255.255")], codes),
                Reply::Refused(ip("127.255.255.255"))
            );
        }
    }

    #[test]
    fn the_cache_respects_a_short_ttl() {
        let ip = |text: &str| text.parse::<Ipv4Addr>().unwrap();
        let cache = Cache::default();
        let now = Instant::now();
        let after = |secs| now + Duration::from_secs(secs);
        assert_eq!(cache.get("a", now), None);

        cache.put("a", &[ip("127.0.0.2")], Some(after(120)), now);
        assert_eq!(cache.get("a", after(119)), Some(vec![ip("127.0.0.2")]));
        assert_eq!(cache.get("a", after(120)), None);
        // A day-long TTL is cut to five minutes, a zero one raised to 30 s.
        cache.put("long", &[ip("127.0.0.2")], Some(after(86_400)), now);
        assert!(cache.get("long", after(299)).is_some());
        assert!(cache.get("long", after(300)).is_none());
        cache.put("zero", &[ip("127.0.0.2")], Some(now), now);
        assert!(cache.get("zero", after(29)).is_some());
        assert!(cache.get("zero", after(30)).is_none());
        // "Not listed" is remembered for a minute.
        cache.put("clean", &[], None, now);
        assert_eq!(cache.get("clean", after(59)), Some(vec![]));
        assert_eq!(cache.get("clean", after(60)), None);
    }

    #[test]
    fn zones_are_host_names() {
        assert!(valid_zone("zen.spamhaus.org"));
        assert!(valid_zone("bl.example"));
        for bad in [
            "",
            "localhost",
            "bl..example",
            ".bl.example",
            "bl example.org",
            "bl.example/x",
        ] {
            assert!(!valid_zone(bad), "{bad:?}");
        }
    }
}
